// Package middleware implements the HTTP middleware chain redxt wraps
// around every route.
//
// It covers four AI.md PARTs:
//
//   - PART 12 — the fixed middleware execution order, the per-IP sliding
//     window rate limiter, and the trusted-proxy client-IP resolution the
//     limiter, blocklist and access log all depend on.
//   - PART 11 — the security headers every response must carry, the six
//     stage output sanitization pipeline, and the Public Endpoint Safety
//     Principle: no stack traces, no internal IPs, no database structure,
//     and no signal telling an attacker whether the username or the
//     password was the wrong half of a failed login.
//   - PART 16 — URL normalization (trailing-slash 301), CORS, and CSRF.
//   - PART 14 — the unified error envelope every rejection is written in,
//     including the rate limiter's 429 body.
//
// Execution order is fixed by PART 12 and is not a tuning knob. Chain
// composes middlewares so the first argument runs first; New assembles
// the whole PART 12 stack from a single Options value:
//
//  1. URLNormalize   — canonical URL, 301 on change
//  2. RequestID      — urlvars.RequestIDMiddleware
//  3. PathSecurity   — traversal, null bytes, encoded separators
//  4. SecurityHeaders
//  5. CORS           — preflight answered here, before any auth work
//  6. FormGuard      — coalesces identical in-flight POSTs
//  7. CSRF           — cookie-authed state change guard
//  8. Allowlist      — sets the bypass flag for 9, 10 and 11
//  9. LoginAttempts  — starts auth-failure accounting before RateLimit
//  10. Blocklist
//  11. RateLimit
//  12. GeoIP         — annotates; gates only when deny/allow lists are set
//  13. Auth
//  14. Logging
//
// CORS and CSRF are the two PART 16 stages PART 12's numbered list does
// not name. CORS sits directly after SecurityHeaders so a preflight is
// answered before the request costs a database lookup, and CSRF sits
// directly after CORS so a forged state-changing request is rejected
// before any credential is verified.
//
// Every middleware in this package is safe for concurrent use and never
// mutates the request beyond the documented URL normalization and the
// context values it attaches.
package middleware

import (
	"context"
	"net/http"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/formguard"
	"github.com/webappsgo/redxt/src/urlvars"
)

// Middleware is one link in the HTTP handler chain.
type Middleware func(http.Handler) http.Handler

// contextKey is this package's unexported context key type, so no other
// package can collide with the values attached here.
type contextKey struct{ name string }

// Chain composes middlewares into a single Middleware, preserving
// execution order: Chain(a, b, c) runs a first, then b, then c, then the
// wrapped handler. Nil entries are skipped, so an optional stage can be
// left unset without the caller building a variable-length slice.
func Chain(middlewares ...Middleware) Middleware {
	stack := make([]Middleware, 0, len(middlewares))
	for _, mw := range middlewares {
		if mw != nil {
			stack = append(stack, mw)
		}
	}
	return func(next http.Handler) http.Handler {
		for i := len(stack) - 1; i >= 0; i-- {
			next = stack[i](next)
		}
		return next
	}
}

// Options carries the configuration for every stage of the PART 12
// chain. DefaultOptions fills it from a *config.Config; callers override
// individual stages afterwards.
type Options struct {
	URLNormalize       URLNormalizeOptions
	PathSecurity       PathSecurityOptions
	Headers            HeadersOptions
	CORS               CORSOptions
	CSRF               CSRFOptions
	Allowlist          AllowlistOptions
	LoginAttempts      LoginAttemptOptions
	Blocklist          BlocklistOptions
	RateLimit          RateLimitOptions
	FileUploadLimit    FileUploadRateLimitOptions
	GeoIP              GeoIPOptions
	Auth               AuthOptions
	Logging            LoggingOptions
	ClientIP           func(*http.Request) string
	RequestBodyLimit   int64
	ActiveRequestLimit func() int
}

// New builds the complete PART 12 middleware chain from opts.
//
// The returned Middleware wraps the router. Stage 2 is
// urlvars.RequestIDMiddleware rather than a local reimplementation: the
// request ID contract (accept a client-supplied UUID, otherwise mint
// one) belongs to urlvars and has one owner.
func New(opts Options) Middleware {
	rateLimit := opts.RateLimit
	if rateLimit.ResolveIdentity == nil {
		rateLimit.ResolveIdentity = func(req *http.Request) (AuthInfo, bool) {
			return resolveIdentityReadOnly(opts.Auth, req)
		}
	}
	return Chain(
		URLNormalize(opts.URLNormalize),
		Middleware(urlvars.RequestIDMiddleware),
		PathSecurity(opts.PathSecurity),
		SecurityHeaders(opts.Headers),
		ActiveRequestLimit(opts.ActiveRequestLimit),
		CORS(opts.CORS),
		func(next http.Handler) http.Handler {
			cookies := append([]string(nil), opts.CSRF.SessionCookieNames...)
			cookies = append(cookies, opts.Auth.SessionCookieNames...)
			return formguard.Middleware(next, cookies, opts.ClientIP, opts.RequestBodyLimit)
		},
		CSRF(opts.CSRF),
		Allowlist(opts.Allowlist),
		LoginAttempts(opts.LoginAttempts),
		Blocklist(opts.Blocklist),
		RateLimit(rateLimit),
		GeoIP(opts.GeoIP),
		Auth(opts.Auth),
		Logging(opts.Logging),
		FileUploadRateLimit(opts.FileUploadLimit),
	)
}

// DefaultOptions derives every stage's settings from server.yml and the
// URL variable resolver.
//
// res supplies the trusted-proxy-aware client address used by the rate
// limiter, the blocklist and the access log; passing nil falls back to
// the request's own TCP peer address, which is correct only when the
// server is not behind a reverse proxy.
//
// The rate limiter is left with no store: the caller must set
// Options.RateLimit.Store to a SQLStore over server.db (or a MemoryStore
// for a single-process deployment) before the chain enforces limits.
func DefaultOptions(cfg *config.Config, res *urlvars.Resolver, allowlist ...*AllowlistLookup) Options {
	clientIP := ClientIPFunc(res)
	apiBase := cfg.APIBasePath()
	allowlistCIDRs := make([]string, 0, len(cfg.Server.Security.Allowlist))
	for _, entry := range cfg.Server.Security.Allowlist {
		allowlistCIDRs = append(allowlistCIDRs, entry.CIDR)
	}
	allowlistMatcher, _ := NewCIDRMatcher(allowlistCIDRs)
	if len(allowlist) > 0 && allowlist[0] != nil {
		allowlistMatcher = allowlist[0].Contains
	}

	return Options{
		URLNormalize: URLNormalizeOptions{},
		PathSecurity: PathSecurityOptions{},
		Headers:      DefaultHeadersOptions(cfg),
		CORS: CORSOptions{
			Configured:        cfg.Web.CORS,
			CurrentConfigured: func() string { return cfg.Web.CORS },
			FQDNOrigin: func(req *http.Request) string {
				if res == nil {
					return ""
				}
				return res.BuildURL(req, "")
			},
			Domains: SplitDomains(config.Domain()),
			LearnedOrigins: func() []string {
				if res == nil {
					return nil
				}
				learned := res.LearnedOrigins()
				origins := make([]string, 0, len(learned))
				for _, origin := range learned {
					origins = append(origins, origin.Scheme+"://"+origin.Host)
				}
				return origins
			},
			IsTrustedProxy: TrustedProxyFunc(res),
		},
		CSRF: CSRFOptions{
			Enabled:          cfg.Server.CSRF.Enabled,
			InitialSetupPath: cfg.AdminBasePath() + "/setup",
			ExemptPaths:      cfg.Server.CSRF.ExemptPaths,
			SessionCookieNames: []string{
				cfg.Server.Session.Admin.CookieName,
				cfg.Server.Session.User.CookieName,
			},
			SessionSameSiteStrict: isSameSiteStrict(cfg.Server.Session.SameSite),
		},
		Allowlist: AllowlistOptions{Enabled: true, ClientIP: clientIP, Contains: allowlistMatcher},
		LoginAttempts: LoginAttemptOptions{
			ClientIP: clientIP,
			Paths:    []string{"/server/auth/login", apiBase + "/server/auth/login"},
			Limit:    50,
		},
		Blocklist: BlocklistOptions{
			Enabled:       cfg.Server.Security.Blocklists.Enabled,
			Action:        cfg.Server.Security.Blocklists.Action,
			RejectMessage: cfg.Server.Security.Blocklists.RejectMessage,
			LogBlocked:    cfg.Server.Security.Blocklists.LogBlocked,
			ClientIP:      clientIP,
		},
		RateLimit: RateLimitOptions{
			Config:             cfg.Server.RateLimit,
			ClientIP:           clientIP,
			StrictLimit:        cfg.Limit.Strict,
			CurrentStrictLimit: func() config.LimitBucket { return cfg.Limit.Strict },
			IsStrictRequest: func(req *http.Request) bool {
				return StrictActionRequest(req, cfg.APIBasePath(), cfg.AdminBasePath())
			},
			AuthRules: []AuthRateRule{
				{Prefix: apiBase + "/server/auth/login", Bucket: BucketLogin},
				{Prefix: apiBase + "/server/auth/passkey/primary", Bucket: BucketLogin},
				{Prefix: apiBase + "/server/auth/password-reset", Bucket: BucketPasswordReset},
				{Prefix: apiBase + "/server/auth/register", Bucket: BucketRegistration},
			},
		},
		FileUploadLimit: FileUploadRateLimitOptions{
			CurrentLimit: func() config.LimitBucket { return cfg.Limit.FileUpload },
			ClientIP:     clientIP,
		},
		GeoIP: GeoIPOptions{ClientIP: clientIP},
		Auth:  AuthOptions{},
		Logging: LoggingOptions{
			ClientIP: clientIP,
		},
		ClientIP:           clientIP,
		RequestBodyLimit:   cfg.Server.Limits.MaxBodySize.Bytes(),
		ActiveRequestLimit: cfg.ActiveRequestLimit,
	}
}

// ClientIPFunc returns the client-address resolver every IP-keyed stage
// uses. It delegates to urlvars so the trusted-proxy rules from PART 12
// have exactly one implementation.
func ClientIPFunc(res *urlvars.Resolver) func(*http.Request) string {
	if res == nil {
		return func(req *http.Request) string {
			return remoteHost(req)
		}
	}
	return res.ClientIP
}

// TrustedProxyFunc returns the trusted-peer predicate CORS uses before
// honoring a reverse-proxy-learned X-Forwarded-Host. A nil resolver
// trusts nothing, which is the safe default.
func TrustedProxyFunc(res *urlvars.Resolver) func(remoteAddr string) bool {
	if res == nil {
		return func(string) bool { return false }
	}
	return res.IsTrustedProxy
}

// isSameSiteStrict reports whether the configured session cookie
// SameSite attribute is Strict, which is the condition PART 16 lets a
// same-origin request use to bypass the CSRF token check.
func isSameSiteStrict(value string) bool {
	return equalFold(value, "strict")
}

// withValue attaches v to the request's context under key and returns
// the derived request.
func withValue(req *http.Request, key contextKey, v any) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), key, v))
}
