package config

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/domain"
)

var errInvalidClusterAPIServer = errors.New("invalid cluster API server URL")
var errInvalidCacheSocketURL = errors.New("invalid Unix cache socket URL")

// InitOnlyVars lists environment values that seed configuration only on
// the first run. Directory variables are consumed by paths.Resolve.
var InitOnlyVars = []string{
	"APPLICATION_NAME",
	"APPLICATION_TAGLINE",
	"DB_TYPE",
	"DB_HOST",
	"DB_PORT",
	"DB_NAME",
	"DB_USER",
	"DB_PASSWORD",
	"DB_TOKEN",
	"DATABASE_DRIVER",
	"DATABASE_URL",
	"CACHE_URL",
	"CACHE_TYPE",
	"CACHE_HOST",
	"CACHE_PORT",
	"CACHE_DB",
	"CACHE_USER",
	"CACHE_PASSWORD",
	"I2P_ENABLED",
	"SMTP_HOST",
	"SMTP_PORT",
	"SMTP_USERNAME",
	"SMTP_TLS",
	"SMTP_PASSWORD",
	"SMTP_FROM_NAME",
	"SMTP_FROM_EMAIL",
}

// ClusterJoinVars are read at every start until this node joins a cluster.
var ClusterJoinVars = []string{"CLUSTER_API_KEY", "CLUSTER_API_SERVER"}

// applyClusterEnv reads automation credentials on every start. The caller
// checks cluster membership and ignores them after this node has joined.
func (c *Config) applyClusterEnv() {
	key := os.Getenv("CLUSTER_API_KEY")
	server := strings.TrimSpace(os.Getenv("CLUSTER_API_SERVER"))
	if key != "" {
		if !validClusterAPIKey(key) {
			c.startupErrors = append(c.startupErrors, "invalid CLUSTER_API_KEY: must contain 64 to 512 printable ASCII characters")
		} else {
			c.clusterAPIKey = key
		}
	}
	if server == "" {
		return
	}
	allowHTTP, err := validateClusterAPIServer(server)
	if err != nil {
		c.startupErrors = append(c.startupErrors, "invalid CLUSTER_API_SERVER: must be an absolute HTTPS URL without a path, or HTTP to a private, loopback, or single-label host")
		return
	}
	if key == "" {
		c.startupErrors = append(c.startupErrors, "CLUSTER_API_SERVER is set without CLUSTER_API_KEY; automated cluster join is disabled")
		return
	}
	if c.clusterAPIKey == "" {
		return
	}
	c.clusterAPIServer = server
	if allowHTTP {
		c.warnf("CLUSTER_API_SERVER uses plain HTTP for private target %s", server)
	}
}

func validClusterAPIKey(key string) bool {
	if len(key) < 64 || len(key) > 512 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return false
		}
	}
	return true
}

func validateClusterAPIServer(raw string) (bool, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Opaque != "" {
		return false, errInvalidClusterAPIServer
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return false, nil
	case "http":
	default:
		return false, errInvalidClusterAPIServer
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsPrivate() || ip.IsLoopback() {
			return true, nil
		}
		return false, errInvalidClusterAPIServer
	}
	if !strings.Contains(host, ".") || strings.EqualFold(host, "localhost") {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return false, errInvalidClusterAPIServer
	}
	for _, address := range addresses {
		if !address.IP.IsPrivate() && !address.IP.IsLoopback() {
			return false, errInvalidClusterAPIServer
		}
	}
	return true, nil
}

// EveryStartVars lists deployment and terminal values checked on every run.
// The paths, mode, display, and URL packages consume their respective names.
var EveryStartVars = []string{
	"NO_COLOR", "TERM", "DOMAIN", "PORT", "LISTEN", "MODE", "DEBUG", "PID_FILE", "TZ",
	"CONFIG_DIR", "DATA_DIR", "LOG_DIR", "DATABASE_DIR", "BACKUP_DIR", "CACHE_DIR",
	"REDXT_OUTPUT_COLOR", "REDXT_OUTPUT_EMOJI",
}

func (c *Config) applyOutputEnv() {
	if value := strings.TrimSpace(os.Getenv("REDXT_OUTPUT_COLOR")); value != "" {
		if _, err := ParseBool(value, false); err == nil || strings.EqualFold(value, "auto") {
			c.Server.Output.Color = value
			c.SetSource("server.output.color", "environment variable REDXT_OUTPUT_COLOR")
		} else {
			c.warnf("invalid REDXT_OUTPUT_COLOR %q, ignoring it", value)
		}
	}
	if value, ok := os.LookupEnv("REDXT_OUTPUT_EMOJI"); ok {
		fallback := c.Server.Output.Emoji != nil && *c.Server.Output.Emoji
		if _, err := ParseBool(value, fallback); err != nil {
			ParseBoolOrDefault("REDXT_OUTPUT_EMOJI", value, fallback)
		} else {
			parsed := ParseBoolOrDefault("REDXT_OUTPUT_EMOJI", value, fallback)
			c.Server.Output.Emoji = &parsed
			c.SetSource("server.output.emoji", "environment variable REDXT_OUTPUT_EMOJI")
		}
	}
}

// applyInitEnv seeds configuration only when server.yml did not exist at startup.
func (c *Config) applyInitEnv(firstRun bool) {
	if !firstRun {
		return
	}
	defaults := DefaultConfig()
	if v := os.Getenv("APPLICATION_NAME"); v != "" {
		if c.Server.ApplicationName == DefaultApplicationName {
			c.Server.ApplicationName = v
		}
		if c.Server.Branding.Title == defaults.Server.Branding.Title {
			c.Server.Branding.Title = v
		}
	}
	if v := os.Getenv("APPLICATION_TAGLINE"); v != "" {
		if c.Server.ApplicationTagline == DefaultApplicationTagline {
			c.Server.ApplicationTagline = v
		}
		if c.Server.Branding.Tagline.Text == "" && !c.Server.Branding.Tagline.IsMap {
			c.Server.Branding.Tagline.Text = v
		}
	}
	c.applyDatabaseInitEnv(defaults)
	c.applyCacheInitEnv()
	if v := strings.TrimSpace(os.Getenv("I2P_ENABLED")); v != "" && c.Server.I2P.Enabled == defaults.Server.I2P.Enabled {
		c.Server.I2P.Enabled = ParseBoolOrDefault("I2P_ENABLED", v, c.Server.I2P.Enabled)
	}

	smtp := &c.Server.Notifications.Email.SMTP
	if v := strings.TrimSpace(os.Getenv("SMTP_HOST")); v != "" && smtp.Host == defaults.Server.Notifications.Email.SMTP.Host {
		smtp.Host = v
	}
	if v := strings.TrimSpace(os.Getenv("SMTP_PORT")); v != "" && smtp.Port == defaults.Server.Notifications.Email.SMTP.Port {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
			smtp.Port = n
		} else {
			c.warnf("invalid SMTP_PORT %q, ignoring it", v)
		}
	}
	if v := os.Getenv("SMTP_USERNAME"); v != "" && smtp.Username == defaults.Server.Notifications.Email.SMTP.Username {
		smtp.Username = v
	}
	if v := os.Getenv("SMTP_PASSWORD"); v != "" && smtp.Password == "" {
		smtp.Password = v
	}
	if v := strings.TrimSpace(os.Getenv("SMTP_TLS")); v != "" && smtp.TLS == defaults.Server.Notifications.Email.SMTP.TLS {
		if isSMTPTLSMode(v) {
			smtp.TLS = v
		} else {
			c.warnf("invalid SMTP_TLS %q, ignoring it", v)
		}
	}
	from := &c.Server.Notifications.Email.From
	if v := os.Getenv("SMTP_FROM_NAME"); v != "" && from.Name == defaults.Server.Notifications.Email.From.Name {
		from.Name = v
	}
	if v := os.Getenv("SMTP_FROM_EMAIL"); v != "" && from.Email == defaults.Server.Notifications.Email.From.Email {
		from.Email = v
	}
}

func (c *Config) applyDatabaseInitEnv(defaults *Config) {
	databaseVars := []string{"DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"}
	setVars := make([]string, 0, len(databaseVars))
	for _, name := range databaseVars {
		if value, ok := os.LookupEnv(name); ok && value != "" {
			setVars = append(setVars, name)
		}
	}
	rawURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	legacyDriver := strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
	if rawURL != "" {
		ignored := append([]string(nil), setVars...)
		if legacyDriver != "" {
			ignored = append(ignored, "DATABASE_DRIVER")
		}
		if len(ignored) > 0 {
			c.warnf("DATABASE_URL is set; ignoring %s", strings.Join(ignored, ", "))
		}
		if c.Server.Database.URL == "" {
			c.Server.Database.URL = rawURL
			if driver := databaseDriverForURL(rawURL); driver != "" {
				c.Server.Database.Type = driver
			}
		}
		return
	}
	if len(setVars) == 0 && legacyDriver == "" {
		return
	}

	db := &c.Server.Database
	typeValue := strings.TrimSpace(os.Getenv("DB_TYPE"))
	if typeValue != "" && legacyDriver != "" && NormalizeDatabaseDriver(typeValue) != NormalizeDatabaseDriver(legacyDriver) {
		c.warnf("DB_TYPE and DATABASE_DRIVER differ; using DB_TYPE")
	}
	if typeValue == "" {
		typeValue = legacyDriver
	}
	if db.URL != "" {
		c.warnf("server.database.url is set; ignoring %s", strings.Join(setVars, ", "))
		return
	}
	if typeValue != "" && db.Type == defaults.Server.Database.Type {
		db.Type = NormalizeDatabaseDriver(typeValue)
	}

	host := strings.TrimSpace(os.Getenv("DB_HOST"))
	if host != "" {
		if strings.HasPrefix(strings.ToLower(host), "file:") || filepath.IsAbs(host) {
			if typeValue == "" || NormalizeDatabaseDriver(typeValue) == "sqlite" {
				db.Type = "sqlite"
				db.URL = sqliteFileURL(host)
			} else {
				db.Host = host
			}
		} else if typeValue == "" {
			c.databaseEnvMissingDriver = true
			db.Type = "invalid-url"
			c.startupErrors = append(c.startupErrors, "DB_HOST is set without DB_TYPE; set DB_TYPE to the database driver")
		} else {
			db.Host = host
		}
	}
	if value := strings.TrimSpace(os.Getenv("DB_PORT")); value != "" {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			c.warnf("invalid DB_PORT; ignoring it")
		} else {
			db.Port = port
		}
	}
	if value := os.Getenv("DB_NAME"); value != "" {
		db.Name = value
	}
	if value := os.Getenv("DB_USER"); value != "" {
		db.User = value
	}
	if value := os.Getenv("DB_PASSWORD"); value != "" {
		db.Password = value
	}
	if value := os.Getenv("DB_TOKEN"); value != "" {
		if db.Type == "libsql" {
			db.Token = value
		} else {
			c.warnf("DB_TOKEN is only used by the libsql driver; ignoring DB_TOKEN")
		}
	}
}

func sqliteFileURL(raw string) string {
	if strings.HasPrefix(strings.ToLower(raw), "file:") {
		return raw
	}
	return (&url.URL{Scheme: "file", Path: raw}).String()
}

func (c *Config) applyCacheInitEnv() {
	cacheVars := []string{"CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"}
	setVars := make([]string, 0, len(cacheVars))
	for _, name := range cacheVars {
		if value, ok := os.LookupEnv(name); ok && value != "" {
			setVars = append(setVars, name)
		}
	}
	rawURL := strings.TrimSpace(os.Getenv("CACHE_URL"))
	if rawURL != "" {
		if len(setVars) > 0 {
			c.warnf("CACHE_URL is set; ignoring %s", strings.Join(setVars, ", "))
		}
		if c.Server.Cache.URL == "" {
			c.Server.Cache.URL = rawURL
			if driver := cacheDriverForURL(rawURL); driver != "" {
				c.Server.Cache.Type = driver
			}
		}
		return
	}
	if len(setVars) == 0 {
		return
	}
	if c.Server.Cache.URL != "" {
		c.warnf("server.cache.url is set; ignoring %s", strings.Join(setVars, ", "))
		return
	}
	cache := &c.Server.Cache
	rawType := strings.TrimSpace(os.Getenv("CACHE_TYPE"))
	rawHost := strings.TrimSpace(os.Getenv("CACHE_HOST"))
	if rawType != "" {
		cache.Type = strings.ToLower(rawType)
	} else if rawHost != "" {
		cache.Type = "valkey"
	}
	if rawHost != "" {
		if strings.HasPrefix(strings.ToLower(rawHost), "unix://") {
			if err := validateUnixCacheHost(rawHost); err != nil {
				c.warnf("invalid CACHE_HOST Unix socket URL; ignoring CACHE_HOST")
			} else {
				cache.Host = rawHost
				cache.Type = "valkey"
				if value, ok := os.LookupEnv("CACHE_PORT"); ok && value != "" {
					c.warnf("CACHE_HOST is a Unix socket URL; ignoring CACHE_PORT")
				}
			}
		} else {
			cache.Host = rawHost
		}
	}
	if rawType == "" && rawHost == "" {
		cache.Type = "memory"
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_PORT")); value != "" && !strings.HasPrefix(strings.ToLower(rawHost), "unix://") {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			c.warnf("invalid CACHE_PORT; using %d", DefaultConfig().Server.Cache.Port)
			cache.Port = DefaultConfig().Server.Cache.Port
		} else {
			cache.Port = port
		}
	}
	if value := strings.TrimSpace(os.Getenv("CACHE_DB")); value != "" {
		index, err := strconv.Atoi(value)
		if err != nil || index < 0 {
			c.warnf("invalid CACHE_DB; using %d", DefaultConfig().Server.Cache.DB)
			cache.DB = DefaultConfig().Server.Cache.DB
		} else {
			cache.DB = index
		}
	}
	if value := os.Getenv("CACHE_USER"); value != "" {
		cache.Username = value
	}
	if value := os.Getenv("CACHE_PASSWORD"); value != "" {
		cache.Password = value
	}
}

func validateUnixCacheHost(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "unix" || u.Host != "" || u.Path == "" || !strings.HasPrefix(u.Path, "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errInvalidCacheSocketURL
	}
	return nil
}

func cacheDriverForURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "valkey", "valkeys", "unix":
		return "valkey"
	case "redis", "rediss":
		return "redis"
	default:
		return ""
	}
}

// isSMTPTLSMode reports whether v is one of config.SMTPTLSModes.
func isSMTPTLSMode(v string) bool {
	for _, m := range SMTPTLSModes {
		if strings.EqualFold(v, m) {
			return true
		}
	}
	return false
}

// Domain returns the DOMAIN environment override, which is the
// highest-priority source for the server's own FQDN after
// reverse-proxy headers.
func Domain() string {
	return strings.Join(domain.NormalizeList(os.Getenv("DOMAIN")), ",")
}
