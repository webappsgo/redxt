package cache

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	redis "github.com/redis/go-redis/v9"
	"github.com/webappsgo/redxt/src/config"
)

type redisCache struct {
	client redis.UniversalClient
	prefix string
}

const allowWindowScript = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local cutoff = now - window
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retry = math.max(0, tonumber(oldest[2]) + window - now)
  return {0, count, retry}
end
redis.call('ZADD', key, now, ARGV[4])
redis.call('PEXPIRE', key, window)
return {1, count + 1, 0}
`

// AllowWindow counts an event atomically in a Redis sorted-set sliding window.
func (c *redisCache) AllowWindow(ctx context.Context, key string, limit int, window time.Duration, now time.Time) (WindowDecision, error) {
	if limit <= 0 || window <= 0 {
		return WindowDecision{}, fmt.Errorf("cache: sliding window limit and duration must be positive")
	}
	windowMS := window.Milliseconds()
	if windowMS < 1 {
		windowMS = 1
	}
	memberBytes := make([]byte, 16)
	if _, err := rand.Read(memberBytes); err != nil {
		return WindowDecision{}, fmt.Errorf("cache: create sliding window member: %w", err)
	}
	nowMS := now.UTC().UnixMilli()
	member := strconv.FormatInt(now.UTC().UnixNano(), 10) + ":" + hex.EncodeToString(memberBytes)
	result, err := c.client.Eval(ctx, allowWindowScript, []string{c.cacheKey(key)}, nowMS, windowMS, limit, member).Result()
	if err != nil {
		return WindowDecision{}, fmt.Errorf("cache: allow sliding window: %w", err)
	}
	values, ok := result.([]interface{})
	if !ok || len(values) != 3 {
		return WindowDecision{}, fmt.Errorf("cache: invalid sliding window response")
	}
	allowed, err := redisResultInt(values[0])
	if err != nil {
		return WindowDecision{}, err
	}
	count, err := redisResultInt(values[1])
	if err != nil {
		return WindowDecision{}, err
	}
	retryMS, err := redisResultInt(values[2])
	if err != nil {
		return WindowDecision{}, err
	}
	return WindowDecision{
		Allowed:    allowed == 1,
		Count:      int(count),
		RetryAfter: time.Duration(retryMS) * time.Millisecond,
	}, nil
}

func redisResultInt(value any) (int64, error) {
	parsed, err := strconv.ParseInt(fmt.Sprint(value), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("cache: invalid sliding window response: %w", err)
	}
	return parsed, nil
}

func newRedisClient(cfg Config) (redis.UniversalClient, error) {
	options, clusterOptions, err := redisOptions(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Cluster || len(cfg.ClusterNodes) > 0 {
		return redis.NewClusterClient(clusterOptions), nil
	}
	return redis.NewClient(options), nil
}

func redisOptions(cfg Config) (*redis.Options, *redis.ClusterOptions, error) {
	clusterMode := cfg.Cluster || len(cfg.ClusterNodes) > 0
	network := "tcp"
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	username, password, db := cfg.Username, cfg.Password, cfg.DB
	tlsEnabled, skipVerify := cfg.TLS, cfg.TLSSkipVerify
	var urlTLS *tls.Config
	var clusterAddrs []string

	if raw := strings.TrimSpace(cfg.URL); raw != "" {
		parsed, err := url.Parse(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("cache: parse URL: %w", err)
		}
		switch strings.ToLower(parsed.Scheme) {
		case "unix":
			if clusterMode {
				return nil, nil, fmt.Errorf("cache: Unix socket URLs do not support cluster mode")
			}
			if parsed.Host != "" || !filepath.IsAbs(parsed.Path) {
				return nil, nil, fmt.Errorf("cache: Unix socket URL must contain an absolute socket path")
			}
			if parsed.User != nil {
				username = parsed.User.Username()
				password, _ = parsed.User.Password()
				if username != "" {
					return nil, nil, fmt.Errorf("cache: Unix socket URL accepts a password but not a username")
				}
			}
			if value := parsed.Query().Get("db"); value != "" {
				db, err = strconv.Atoi(value)
				if err != nil || db < 0 {
					return nil, nil, fmt.Errorf("cache: invalid database number %q in Unix socket URL", value)
				}
			}
			for key := range parsed.Query() {
				if key != "db" {
					return nil, nil, fmt.Errorf("cache: unsupported Unix socket URL option %q", key)
				}
			}
			network, addr, tlsEnabled = "unix", parsed.Path, false
		case "valkey", "valkeys", "redis", "rediss":
			if strings.EqualFold(parsed.Scheme, "valkey") {
				parsed.Scheme = "redis"
			} else if strings.EqualFold(parsed.Scheme, "valkeys") {
				parsed.Scheme = "rediss"
			}
			query := parsed.Query()
			if value := query.Get("tls"); value != "" {
				var parsed bool
				parsed, parseErr := config.ParseBool(value, false)
				if parseErr != nil {
					return nil, nil, fmt.Errorf("cache: invalid tls URL option %q", value)
				}
				tlsEnabled = parsed
				query.Del("tls")
			}
			if value := query.Get("tls_skip_verify"); value != "" {
				var parsed bool
				parsed, parseErr := config.ParseBool(value, false)
				if parseErr != nil {
					return nil, nil, fmt.Errorf("cache: invalid tls_skip_verify URL option %q", value)
				}
				skipVerify = parsed
				query.Del("tls_skip_verify")
			}
			parsed.RawQuery = query.Encode()
			parsedOptions, parseErr := redis.ParseURL(parsed.String())
			if parseErr != nil {
				return nil, nil, fmt.Errorf("cache: parse URL options: %w", parseErr)
			}
			network, addr = parsedOptions.Network, parsedOptions.Addr
			username, password, db = parsedOptions.Username, parsedOptions.Password, parsedOptions.DB
			if parsedOptions.TLSConfig != nil {
				urlTLS = parsedOptions.TLSConfig
				tlsEnabled = true
			}
		default:
			return nil, nil, fmt.Errorf("cache: unsupported URL scheme %q", parsed.Scheme)
		}
	} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.Host)), "unix://") {
		parsed, err := url.Parse(strings.TrimSpace(cfg.Host))
		if err != nil || parsed.Scheme != "unix" || parsed.Host != "" || !filepath.IsAbs(parsed.Path) || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
			return nil, nil, fmt.Errorf("cache: Unix socket host must contain an absolute socket path")
		}
		if clusterMode {
			return nil, nil, fmt.Errorf("cache: Unix socket hosts do not support cluster mode")
		}
		network, addr, tlsEnabled = "unix", parsed.Path, false
	}

	tlsConfig, err := makeTLSConfig(cfg, tlsEnabled, skipVerify, urlTLS)
	if err != nil {
		return nil, nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultConfig().Timeout
	}
	poolSize := cfg.PoolSize
	if poolSize <= 0 {
		poolSize = DefaultConfig().PoolSize
	}
	minIdle := cfg.MinIdle
	if minIdle < 0 {
		minIdle = 0
	}
	options := &redis.Options{
		Network:      network,
		Addr:         addr,
		Username:     username,
		Password:     password,
		DB:           db,
		PoolSize:     poolSize,
		MinIdleConns: minIdle,
		DialTimeout:  timeout,
		ReadTimeout:  timeout,
		WriteTimeout: timeout,
		TLSConfig:    tlsConfig,
	}
	if clusterMode {
		clusterAddrs = append(clusterAddrs, cfg.ClusterNodes...)
		if len(clusterAddrs) == 0 {
			clusterAddrs = []string{addr}
		}
		return nil, &redis.ClusterOptions{
			Addrs:        clusterAddrs,
			Username:     username,
			Password:     password,
			PoolSize:     poolSize,
			MinIdleConns: minIdle,
			DialTimeout:  timeout,
			ReadTimeout:  timeout,
			WriteTimeout: timeout,
			TLSConfig:    tlsConfig,
		}, nil
	}
	return options, nil, nil
}

func makeTLSConfig(cfg Config, enabled, skipVerify bool, parsed *tls.Config) (*tls.Config, error) {
	if !enabled {
		if cfg.TLSCA != "" || cfg.TLSCert != "" || cfg.TLSKey != "" {
			return nil, fmt.Errorf("cache: TLS files require TLS to be enabled")
		}
		return nil, nil
	}
	if cfg.TLSCA != "" {
		skipVerify = false
	}
	var result *tls.Config
	if parsed != nil {
		result = parsed.Clone()
	} else {
		result = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	result.InsecureSkipVerify = skipVerify
	if cfg.TLSCA != "" {
		pem, err := os.ReadFile(cfg.TLSCA)
		if err != nil {
			return nil, fmt.Errorf("cache: read CA certificate: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if ok := pool.AppendCertsFromPEM(pem); !ok {
			return nil, fmt.Errorf("cache: CA file contains no certificates")
		}
		result.RootCAs = pool
	}
	if cfg.TLSCert != "" || cfg.TLSKey != "" {
		if cfg.TLSCert == "" || cfg.TLSKey == "" {
			return nil, fmt.Errorf("cache: both client certificate and key are required")
		}
		pair, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("cache: load client certificate: %w", err)
		}
		result.Certificates = []tls.Certificate{pair}
	}
	return result, nil
}

func (c *redisCache) cacheKey(key string) string {
	return c.prefix + key
}

func (c *redisCache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	value, err := c.client.Get(ctx, c.cacheKey(key)).Bytes()
	if err == redis.Nil {
		recordGet(ctx, false)
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("cache: get: %w", err)
	}
	recordGet(ctx, true)
	return value, true, nil
}

func (c *redisCache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := c.client.Set(ctx, c.cacheKey(key), value, ttl).Err(); err != nil {
		return fmt.Errorf("cache: set: %w", err)
	}
	return nil
}

func (c *redisCache) Delete(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	prefixed := make([]string, 0, len(keys))
	for _, key := range keys {
		prefixed = append(prefixed, c.cacheKey(key))
	}
	if err := c.client.Del(ctx, prefixed...).Err(); err != nil {
		return fmt.Errorf("cache: delete: %w", err)
	}
	return nil
}

func (c *redisCache) DeletePrefix(ctx context.Context, prefix string) error {
	pattern := escapeScanPattern(c.cacheKey(prefix)) + "*"
	if cluster, ok := c.client.(*redis.ClusterClient); ok {
		return cluster.ForEachMaster(ctx, func(ctx context.Context, node *redis.Client) error {
			return scanDelete(ctx, node, pattern)
		})
	}
	client, ok := c.client.(*redis.Client)
	if !ok {
		return fmt.Errorf("cache: unsupported client for prefix deletion")
	}
	return scanDelete(ctx, client, pattern)
}

func scanDelete(ctx context.Context, client redis.Cmdable, pattern string) error {
	var cursor uint64
	var keysToDelete []string
	for {
		keys, next, err := client.Scan(ctx, cursor, pattern, 1000).Result()
		if err != nil {
			return fmt.Errorf("cache: scan prefix: %w", err)
		}
		keysToDelete = append(keysToDelete, keys...)
		cursor = next
		if cursor == 0 {
			break
		}
	}
	for start := 0; start < len(keysToDelete); start += 1000 {
		end := min(start+1000, len(keysToDelete))
		if err := client.Del(ctx, keysToDelete[start:end]...).Err(); err != nil {
			return fmt.Errorf("cache: delete prefix: %w", err)
		}
	}
	return nil
}

func escapeScanPattern(value string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`).Replace(value)
}

func (c *redisCache) SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	stored, err := c.client.SetNX(ctx, c.cacheKey(key), value, ttl).Result()
	if err != nil {
		return false, fmt.Errorf("cache: set if absent: %w", err)
	}
	return stored, nil
}

func (c *redisCache) Ping(ctx context.Context) error {
	if err := c.client.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("cache: ping: %w", err)
	}
	return nil
}

func (c *redisCache) Close() error {
	return c.client.Close()
}
