package middleware

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/cache"
	"github.com/webappsgo/redxt/src/config"
)

// CacheRateLimitStore enforces request budgets with a backend-wide atomic
// sliding window so every server node shares the same decision.
type CacheRateLimitStore struct {
	Counter cache.WindowCounter
	Timeout time.Duration
}

// NewCacheRateLimitStore creates a distributed rate-limit adapter.
func NewCacheRateLimitStore(counter cache.WindowCounter) *CacheRateLimitStore {
	return &CacheRateLimitStore{Counter: counter, Timeout: time.Second}
}

// Allow counts one request in the cache backend.
func (s *CacheRateLimitStore) Allow(identifier, bucket string, limit int, window time.Duration, now time.Time) (Decision, error) {
	if s == nil || s.Counter == nil {
		return Decision{}, fmt.Errorf("rate limit cache counter is unavailable")
	}
	if limit <= 0 || window <= 0 {
		return Decision{}, fmt.Errorf("rate limit window must have positive limit and duration")
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	identity := sha256.Sum256([]byte(identifier))
	key := fmt.Sprintf("rate:v1:{%x}:%s:%d", identity, bucket, window.Milliseconds())
	result, err := s.Counter.AllowWindow(ctx, key, limit, window, now)
	if err != nil {
		return Decision{}, err
	}
	remaining := limit - result.Count
	if remaining < 0 {
		remaining = 0
	}
	return Decision{Allowed: result.Allowed, Bucket: bucket, Limit: limit, Remaining: remaining, RetryAfter: result.RetryAfter}, nil
}

// Rate-limit bucket names. They are stored verbatim in the bucket column
// of the rate_limits table, so a cluster shares one budget per client
// per class rather than one per node.
const (
	// BucketRead limits GET and HEAD.
	BucketRead = "read"
	// BucketWrite limits POST, PUT, PATCH and DELETE.
	BucketWrite = "write"
	// BucketHealth limits the health and status endpoints, which
	// monitoring polls far more often than a human browses.
	BucketHealth = "health"
	// BucketGlobal is the per-IP ceiling across every other class.
	BucketGlobal = "global"
	// BucketLogin limits login attempts.
	BucketLogin = "login"
	// BucketPasswordReset limits password reset requests.
	BucketPasswordReset = "password_reset"
	// BucketRegistration limits account registrations.
	BucketRegistration = "registration"
	// BucketFileUpload limits multipart file transfers.
	BucketFileUpload = "file_upload"
	// BucketStrict limits sensitive token and restore actions.
	BucketStrict = "strict"
)

// PART 12 rate-limit defaults, applied when server.yml leaves a bucket
// unset. They are stated as a request count and a window length.
const (
	// DefaultReadRequests is the read budget per DefaultWindow.
	DefaultReadRequests = 120
	// DefaultWriteRequests is the write budget per DefaultWindow.
	DefaultWriteRequests = 10
	// DefaultHealthRequests is the health budget per DefaultWindow.
	DefaultHealthRequests = 120
	// DefaultGlobalBurst is the per-IP ceiling across all classes, per
	// DefaultWindow.
	DefaultGlobalBurst = 240
	// DefaultWindow is the window the general buckets use.
	DefaultWindow = time.Minute
	// DefaultLoginRequests is the login budget per DefaultLoginWindow.
	DefaultLoginRequests = 5
	// DefaultLoginWindow is the login window, 15 minutes.
	DefaultLoginWindow = 15 * time.Minute
	// DefaultPasswordResetRequests is the reset budget per hour.
	DefaultPasswordResetRequests = 3
	// DefaultRegistrationRequests is the registration budget per hour.
	DefaultRegistrationRequests = 5
	// DefaultAuthLongWindow is the window the reset and registration
	// buckets use, one hour.
	DefaultAuthLongWindow = time.Hour
)

// defaultHealthPaths are the endpoints billed to the health bucket.
var defaultHealthPaths = []string{"/healthz", "/readyz", "/livez", "/server/healthz", "/server/status"}

// Decision is one rate-limit verdict.
type Decision struct {
	// Allowed reports whether the request may proceed.
	Allowed bool
	// Bucket names the rule that produced the verdict.
	Bucket string
	// Limit is the bucket's request budget.
	Limit int
	// Remaining is the budget left after this request, never negative.
	Remaining int
	// RetryAfter is how long the client must wait before the budget
	// frees up. It is zero on an allowed request.
	RetryAfter time.Duration
}

// RateLimitStore records and evaluates the sliding windows.
//
// Allow counts one request against a bucket and returns the verdict. It
// must be safe for concurrent use. An implementation that fails — a
// database that is briefly unreachable, say — returns an error rather
// than a verdict, and middleware uses its warmed in-process store.
type RateLimitStore interface {
	Allow(identifier, bucket string, limit int, window time.Duration, now time.Time) (Decision, error)
}

// AuthRateRule maps a path prefix to one of the stricter authentication
// buckets. The first matching rule wins, so list the more specific
// prefixes first.
type AuthRateRule struct {
	// Prefix is the path prefix the rule covers, matched on segment
	// boundaries.
	Prefix string
	// Bucket is the bucket to bill matching requests to.
	Bucket string
}

// RateLimitOptions configures the PART 12 rate-limit stage.
type RateLimitOptions struct {
	// Config carries the server.rate_limit.* settings. Buckets left at
	// zero fall back to the PART 12 defaults.
	Config config.RateLimit
	// CurrentConfig returns the active settings when they can change without
	// rebuilding the middleware chain.
	CurrentConfig func() config.RateLimit
	// StrictLimit contains the sensitive-action budget.
	StrictLimit config.LimitBucket
	// CurrentStrictLimit returns the active sensitive-action budget.
	CurrentStrictLimit func() config.LimitBucket
	// IsStrictRequest identifies token and restore actions.
	IsStrictRequest func(*http.Request) bool
	// ResolveIdentity performs a read-only credential lookup before the auth stage.
	ResolveIdentity func(*http.Request) (AuthInfo, bool)

	// Store records the sliding windows. Nil selects an in-process store.
	Store RateLimitStore
	// FallbackStore is preloaded with the last durable counter snapshot.
	// Nil creates an empty in-process store for fallback enforcement.
	FallbackStore *MemoryStore

	// ClientIP resolves the trusted-proxy-aware client address, which is
	// the identifier every bucket is keyed by. Nil falls back to the
	// request's TCP peer.
	ClientIP func(*http.Request) string

	// AuthRules maps authentication paths to their stricter buckets.
	AuthRules []AuthRateRule

	// HealthPaths overrides the endpoints billed to the health bucket.
	HealthPaths []string

	// Now supplies the current time. Nil uses time.Now. Tests inject a
	// clock here so a window boundary is exact rather than raced.
	Now func() time.Time

	// OnError is called once when the store enters fallback mode. Nil
	// discards the error.
	OnError func(*http.Request, error)

	// OnFallback reports whether local counters are enforcing limits
	// because the primary store failed. Nil discards the state.
	OnFallback func(bool)
}

// rateLimitBody is the PART 14 envelope for a 429. It is a dedicated
// type rather than the shared apierror.Response because retry_after is
// specific to this rejection.
type rateLimitBody struct {
	// OK is always false.
	OK bool `json:"ok"`
	// Error is the machine-readable code.
	Error string `json:"error"`
	// Message is the human-readable summary.
	Message string `json:"message"`
	// RetryAfter is the wait in whole seconds, matching the Retry-After
	// header.
	RetryAfter int `json:"retry_after"`
}

// RateLimit returns the PART 12 rate-limit middleware.
//
// Every request is billed to its class bucket — read, write, health, or
// one of the stricter authentication buckets — and, unless it landed in
// an authentication bucket, to the per-IP global burst ceiling as well.
// Authentication paths are exempt from the global ceiling because their
// own budgets are already far tighter than it.
//
// The identifier is the trusted-proxy-aware client IP, so a client
// behind a reverse proxy is limited as itself rather than as the proxy.
// Allow-listed clients skip the stage entirely.
//
// A rejection is a 429 carrying Retry-After and the PART 14 envelope. A
// primary-store failure switches to a warmed local counter so the outage
// never disables enforcement.
func RateLimit(opts RateLimitOptions) Middleware {
	if opts.Store == nil {
		opts.Store = NewMemoryStore()
	}
	clientIP := opts.ClientIP
	if clientIP == nil {
		clientIP = remoteHost
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	healthPaths := opts.HealthPaths
	if len(healthPaths) == 0 {
		healthPaths = defaultHealthPaths
	}
	fallback := opts.FallbackStore
	if fallback == nil {
		fallback = NewMemoryStore()
	}
	_, primaryIsMemory := opts.Store.(*MemoryStore)
	var fallbackActive atomic.Bool

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if IsAllowlisted(req.Context()) {
				next.ServeHTTP(w, req)
				return
			}

			identifier := clientIP(req)
			globalIdentifier := identifier
			at := now()
			current := opts
			if opts.CurrentConfig != nil {
				current.Config = opts.CurrentConfig()
			}
			global := globalBucket(current.Config)
			if current.CurrentStrictLimit != nil {
				current.StrictLimit = current.CurrentStrictLimit()
			}
			bucket, limit, window, isAuth := classify(current, healthPaths, req)
			if bucket == BucketStrict && current.ResolveIdentity != nil {
				if info, ok := current.ResolveIdentity(req); ok && info.Subject != "" {
					owner := info.TokenOwnerType
					if owner == "" {
						owner = info.Kind
					}
					identifier = "owner:" + owner + ":" + info.Subject
				}
			}
			usedFallback := false
			defer func() {
				if usedFallback {
					fallbackActive.Store(true)
					if current.OnFallback != nil {
						current.OnFallback(true)
					}
					return
				}
				if fallbackActive.Swap(false) && current.OnFallback != nil {
					current.OnFallback(false)
				}
			}()
			allow := func(identity, bucket string, limit int, window time.Duration) Decision {
				decision, err := current.Store.Allow(identity, bucket, limit, window, at)
				if err == nil {
					if !primaryIsMemory && decision.Allowed {
						_, _ = fallback.Allow(identity, bucket, limit, window, at)
					}
					return decision
				}
				usedFallback = true
				if !fallbackActive.Swap(true) {
					reportRateLimitError(current, req, err)
				}
				local, _ := fallback.Allow(identity, bucket, limit, window, at)
				return local
			}

			decision := allow(identifier, bucket, limit, window)
			if !decision.Allowed {
				writeRateLimited(w, decision)
				return
			}

			if !isAuth && global.Requests > 0 {
				globalDecision := allow(globalIdentifier, BucketGlobal, global.Requests, global.Window.Duration())
				if !globalDecision.Allowed {
					writeRateLimited(w, globalDecision)
					return
				}
			}

			next.ServeHTTP(w, req)
		})
	}
}

// classify picks the bucket a request is billed to and that bucket's
// budget. Authentication paths win over the method-based classes: a
// login POST is a login attempt first and a write second.
func classify(opts RateLimitOptions, healthPaths []string, req *http.Request) (bucket string, limit int, window time.Duration, isAuth bool) {
	if opts.IsStrictRequest != nil && opts.IsStrictRequest(req) {
		strict := opts.StrictLimit
		if strict.Requests < 1 {
			strict.Requests = 10
		}
		if strict.Window < 1 {
			strict.Window = 900
		}
		return BucketStrict, strict.Requests, time.Duration(strict.Window) * time.Second, false
	}
	for _, rule := range opts.AuthRules {
		if matchesPathPrefix(req.URL.Path, rule.Prefix) {
			b := authBucket(opts.Config.Auth, rule.Bucket)
			return rule.Bucket, b.Requests, b.Window.Duration(), true
		}
	}
	if matchesAnyPath(req.URL.Path, healthPaths) {
		b := resolveBucket(opts.Config.Health, DefaultHealthRequests, DefaultWindow)
		return BucketHealth, b.Requests, b.Window.Duration(), false
	}
	if req.Method == http.MethodGet || req.Method == http.MethodHead {
		b := resolveBucket(opts.Config.Read, DefaultReadRequests, DefaultWindow)
		return BucketRead, b.Requests, b.Window.Duration(), false
	}
	b := resolveBucket(opts.Config.Write, DefaultWriteRequests, DefaultWindow)
	return BucketWrite, b.Requests, b.Window.Duration(), false
}

// authBucket returns the configured budget for one of the stricter
// authentication buckets, falling back to the PART 12 defaults. An
// unrecognized bucket name is treated as a login, which is the tightest
// of the three and therefore the safe default.
func authBucket(cfg config.AuthRateLimit, bucket string) config.RateBucket {
	switch bucket {
	case BucketPasswordReset:
		return resolveBucket(cfg.PasswordReset, DefaultPasswordResetRequests, DefaultAuthLongWindow)
	case BucketRegistration:
		return resolveBucket(cfg.Registration, DefaultRegistrationRequests, DefaultAuthLongWindow)
	default:
		return resolveBucket(cfg.Login, DefaultLoginRequests, DefaultLoginWindow)
	}
}

// globalBucket returns the per-IP ceiling across all classes.
func globalBucket(cfg config.RateLimit) config.RateBucket {
	requests := cfg.GlobalBurst
	if requests <= 0 {
		requests = DefaultGlobalBurst
	}
	return config.RateBucket{Requests: requests, Window: config.Duration(DefaultWindow)}
}

// RateLimitWindows returns the active duration for every persisted bucket.
func RateLimitWindows(cfg config.RateLimit, settings ...config.LimitSettings) map[string]time.Duration {
	read := resolveBucket(cfg.Read, DefaultReadRequests, DefaultWindow)
	write := resolveBucket(cfg.Write, DefaultWriteRequests, DefaultWindow)
	health := resolveBucket(cfg.Health, DefaultHealthRequests, DefaultWindow)
	login := authBucket(cfg.Auth, BucketLogin)
	passwordReset := authBucket(cfg.Auth, BucketPasswordReset)
	registration := authBucket(cfg.Auth, BucketRegistration)
	global := globalBucket(cfg)
	fileUpload := config.LimitBucket{Requests: 10, Window: 3600}
	strict := config.LimitBucket{Requests: 10, Window: 900}
	if len(settings) > 0 {
		fileUpload = settings[0].FileUpload
		strict = settings[0].Strict
	}
	if fileUpload.Requests <= 0 {
		fileUpload.Requests = 10
	}
	if fileUpload.Window <= 0 {
		fileUpload.Window = 3600
	}
	if strict.Requests <= 0 {
		strict.Requests = 10
	}
	if strict.Window <= 0 {
		strict.Window = 900
	}
	return map[string]time.Duration{
		BucketRead:          read.Window.Duration(),
		BucketWrite:         write.Window.Duration(),
		BucketHealth:        health.Window.Duration(),
		BucketGlobal:        global.Window.Duration(),
		BucketLogin:         login.Window.Duration(),
		BucketPasswordReset: passwordReset.Window.Duration(),
		BucketRegistration:  registration.Window.Duration(),
		BucketFileUpload:    time.Duration(fileUpload.Window) * time.Second,
		BucketStrict:        time.Duration(strict.Window) * time.Second,
	}
}

// StrictActionRequest reports whether a request can issue, reveal, rotate, or
// revoke a token, or restore a backup. It recognizes both API and web routes.
func StrictActionRequest(r *http.Request, apiBase, adminBase string) bool {
	if r == nil {
		return false
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	if strictTokenAction(path, r.Method) {
		return true
	}
	if apiBase != "" && strings.HasPrefix(path, apiBase+"/") {
		path = strings.TrimPrefix(path, apiBase)
		if strictTokenAction(path, r.Method) {
			return true
		}
	}
	if r.Method == http.MethodPost && (path == adminBase+"/backup/restore" || path == apiBase+adminBase+"/backup/restore") {
		return true
	}
	return false
}

func strictTokenAction(path, method string) bool {
	if method != http.MethodPost && method != http.MethodDelete && method != http.MethodGet {
		return false
	}
	segments := strings.Split(strings.Trim(path, "/"), "/")
	hasTokenSegment := false
	for _, segment := range segments {
		if segment == "token" || segment == "tokens" {
			hasTokenSegment = true
			break
		}
	}
	if !hasTokenSegment {
		return false
	}
	last := segments[len(segments)-1]
	switch method {
	case http.MethodPost, http.MethodDelete:
		return true
	case http.MethodGet:
		return last == "reveal"
	default:
		return false
	}
}

// resolveBucket fills a bucket's unset fields from the PART 12 defaults.
func resolveBucket(bucket config.RateBucket, requests int, window time.Duration) config.RateBucket {
	if bucket.Requests <= 0 {
		bucket.Requests = requests
	}
	if bucket.Window.Duration() <= 0 {
		bucket.Window = config.Duration(window)
	}
	return bucket
}

// writeRateLimited sends the PART 14 429 response: the Retry-After
// header browsers and well-behaved clients honor, and the JSON envelope
// every other rejection in the API uses.
func writeRateLimited(w http.ResponseWriter, decision Decision) {
	seconds := int(decision.RetryAfter / time.Second)
	if decision.RetryAfter%time.Second != 0 {
		seconds++
	}
	if seconds < 1 {
		seconds = 1
	}

	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Retry-After", strconv.Itoa(seconds))
	h.Set("X-RateLimit-Limit", strconv.Itoa(decision.Limit))
	h.Set("X-RateLimit-Remaining", "0")
	w.WriteHeader(http.StatusTooManyRequests)

	_ = apierror.WriteJSON(w, rateLimitBody{
		OK:         false,
		Error:      "RATE_LIMITED",
		Message:    "Too many requests",
		RetryAfter: seconds,
	})
}

// reportRateLimitError hands a store failure to the configured hook.
func reportRateLimitError(opts RateLimitOptions, req *http.Request, err error) {
	if opts.OnError != nil {
		opts.OnError(req, err)
	}
}

// MemoryStore is the in-process sliding-window counter used on the
// request path. Its snapshots are persisted by SQLStore outside requests.
type MemoryStore struct {
	mu      sync.Mutex
	windows map[string]*memoryWindow
}

type memoryWindow struct {
	identifier string
	bucket     string
	duration   time.Duration
	stamps     []time.Time
}

// NewMemoryStore returns an empty in-process store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{windows: make(map[string]*memoryWindow)}
}

// Allow counts one request against a bucket and returns the verdict.
//
// Timestamps older than the window are dropped on every call, so the
// map holds at most one window's worth of history per active key and
// needs no separate sweep. A rejected request is not recorded: a client
// that keeps hammering a closed window must not push its own retry time
// further out with every attempt.
func (s *MemoryStore) Allow(identifier, bucket string, limit int, window time.Duration, now time.Time) (Decision, error) {
	if limit <= 0 || window <= 0 {
		return Decision{Allowed: true, Bucket: bucket, Limit: limit}, nil
	}
	key := memoryWindowKey(identifier, bucket, window)
	cutoff := now.Add(-window)

	s.mu.Lock()
	defer s.mu.Unlock()

	state := s.windows[key]
	if state == nil {
		state = &memoryWindow{identifier: identifier, bucket: bucket, duration: window}
		s.windows[key] = state
	}
	stamps := state.stamps
	kept := stamps[:0]
	for _, stamp := range stamps {
		if stamp.After(cutoff) {
			kept = append(kept, stamp)
		}
	}

	if len(kept) >= limit {
		state.stamps = kept
		retry := kept[0].Add(window).Sub(now)
		if retry < 0 {
			retry = 0
		}
		return Decision{Allowed: false, Bucket: bucket, Limit: limit, RetryAfter: retry}, nil
	}

	kept = append(kept, now)
	state.stamps = kept
	return Decision{Allowed: true, Bucket: bucket, Limit: limit, Remaining: limit - len(kept)}, nil
}

// RateLimitCounter is one persisted bucket/window snapshot.
type RateLimitCounter struct {
	Identifier  string
	Bucket      string
	WindowStart time.Time
	Count       int
	UpdatedAt   time.Time
}

// Snapshot returns accepted requests grouped into the persisted bucket
// windows. Expired events are omitted and output order is deterministic.
func (s *MemoryStore) Snapshot() []RateLimitCounter {
	s.mu.Lock()
	defer s.mu.Unlock()

	counters := make([]RateLimitCounter, 0)
	for _, state := range s.windows {
		grouped := make(map[time.Time]RateLimitCounter)
		for _, stamp := range state.stamps {
			start := stamp.UTC().Truncate(state.duration)
			counter := grouped[start]
			counter.Identifier = state.identifier
			counter.Bucket = state.bucket
			counter.WindowStart = start
			counter.Count++
			if stamp.After(counter.UpdatedAt) {
				counter.UpdatedAt = stamp
			}
			grouped[start] = counter
		}
		for _, counter := range grouped {
			counters = append(counters, counter)
		}
	}
	sort.Slice(counters, func(i, j int) bool {
		if counters[i].Identifier != counters[j].Identifier {
			return counters[i].Identifier < counters[j].Identifier
		}
		if counters[i].Bucket != counters[j].Bucket {
			return counters[i].Bucket < counters[j].Bucket
		}
		return counters[i].WindowStart.Before(counters[j].WindowStart)
	})
	return counters
}

// Restore seeds the in-process windows from the last durable database
// snapshot. The bucket window map comes from the active rate-limit config.
func (s *MemoryStore) Restore(counters []RateLimitCounter, windows map[string]time.Duration, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, counter := range counters {
		window := windows[counter.Bucket]
		if window <= 0 || counter.Count <= 0 {
			continue
		}
		stamp := counter.UpdatedAt
		if stamp.IsZero() {
			stamp = counter.WindowStart
		}
		if !stamp.After(now.Add(-window)) {
			continue
		}
		key := memoryWindowKey(counter.Identifier, counter.Bucket, window)
		state := s.windows[key]
		if state == nil {
			state = &memoryWindow{identifier: counter.Identifier, bucket: counter.Bucket, duration: window}
			s.windows[key] = state
		}
		for i := 0; i < counter.Count; i++ {
			state.stamps = append(state.stamps, stamp)
		}
	}
}

func memoryWindowKey(identifier, bucket string, window time.Duration) string {
	return identifier + "\x00" + bucket + "\x00" + strconv.FormatInt(int64(window), 10)
}

// Purge drops every recorded request older than cutoff, and every key
// left with no requests at all. A long-running server calls it from the
// PART 19 scheduler with a cutoff one longest-window back, so keys for
// clients that stopped calling do not accumulate.
func (s *MemoryStore) Purge(cutoff time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, state := range s.windows {
		live := state.stamps[:0]
		for _, stamp := range state.stamps {
			if stamp.After(cutoff) {
				live = append(live, stamp)
			}
		}
		if len(live) == 0 {
			delete(s.windows, key)
			continue
		}
		state.stamps = live
	}
}
