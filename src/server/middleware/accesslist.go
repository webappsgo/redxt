package middleware

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
)

// allowlistKey marks a request whose client IP is on the allow-list.
var allowlistKey = contextKey{name: "allowlisted"}

// AllowlistOptions configures the PART 12 allow-list stage.
type AllowlistOptions struct {
	// Enabled turns the stage on. A disabled allow-list marks nothing,
	// which leaves the block-list and the rate limiter fully in force.
	Enabled bool

	// ClientIP resolves the trusted-proxy-aware client address. Nil falls
	// back to the request's TCP peer.
	ClientIP func(*http.Request) string

	// Contains reports whether an IP is on the allow-list. Build it with
	// NewCIDRMatcher so a CIDR block and a bare address behave alike.
	// Nil matches nothing.
	Contains func(ip string) bool
}

// BlocklistOptions configures the PART 12 block-list stage.
type BlocklistOptions struct {
	// Enabled turns the stage on.
	Enabled bool
	// Action is reject (the default) or drop, which aborts the connection.
	Action string
	// RejectMessage overrides the standard FORBIDDEN message when non-empty.
	RejectMessage string
	// LogBlocked controls whether blocked client addresses are reported.
	LogBlocked bool
	// Logf receives the blocked client IP and request path.
	Logf func(ip, path string)

	// ClientIP resolves the trusted-proxy-aware client address. Nil falls
	// back to the request's TCP peer.
	ClientIP func(*http.Request) string

	// Contains reports whether an IP is blocked. Nil matches nothing.
	Contains func(ip string) bool
	// PersistentIPBlocked checks manual and automatically persisted IP blocks.
	PersistentIPBlocked func(ip string) bool
	// MatchDomain reports whether a request target is covered by a domain source.
	MatchDomain func(target string) bool
	// OnBlocked records a rejected request for aggregate blocklist statistics.
	OnBlocked func()
	// OnPolicyHit queues a summary-only webhook for a rejected HTTP request.
	OnPolicyHit func()
	// CurrentSettings returns the current hot-reloaded policy when configured.
	CurrentSettings func() BlocklistRuntimeSettings
}

// BlocklistRuntimeSettings contains the policy values that can be changed
// without restarting the HTTP listeners.
type BlocklistRuntimeSettings struct {
	Enabled       bool
	Action        string
	RejectMessage string
	LogBlocked    bool
}

// Allowlist returns the PART 12 allow-list middleware.
//
// It never short-circuits a request. Its only job is to mark the ones
// whose client IP is explicitly trusted, so the three stages after it —
// the block-list, the rate limiter and the GeoIP annotation — can let
// them through. Marking rather than skipping keeps the decision in one
// place: an operator who allow-lists their monitoring host does not have
// to also add it to a second exemption list for every later stage.
func Allowlist(opts AllowlistOptions) Middleware {
	if !opts.Enabled || opts.Contains == nil {
		return passthrough
	}
	clientIP := opts.ClientIP
	if clientIP == nil {
		clientIP = remoteHost
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if opts.Contains(clientIP(req)) {
				req = withValue(req, allowlistKey, true)
			}
			next.ServeHTTP(w, req)
		})
	}
}

// Blocklist returns the PART 12 block-list middleware, which refuses a
// blocked client with the PART 14 FORBIDDEN envelope.
//
// It runs after the allow-list so an explicitly trusted address is never
// caught by a broad CIDR block, and before the rate limiter so a blocked
// client costs no counter write.
func Blocklist(opts BlocklistOptions) Middleware {
	if opts.CurrentSettings == nil && (!opts.Enabled || opts.Contains == nil && opts.MatchDomain == nil) && opts.PersistentIPBlocked == nil {
		return passthrough
	}
	clientIP := opts.ClientIP
	if clientIP == nil {
		clientIP = remoteHost
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			settings := BlocklistRuntimeSettings{
				Enabled: opts.Enabled, Action: opts.Action,
				RejectMessage: opts.RejectMessage, LogBlocked: opts.LogBlocked,
			}
			if opts.CurrentSettings != nil {
				settings = opts.CurrentSettings()
			}
			if !settings.Enabled && opts.PersistentIPBlocked == nil {
				next.ServeHTTP(w, req)
				return
			}
			ip := clientIP(req)
			blockedIP := opts.PersistentIPBlocked != nil && opts.PersistentIPBlocked(ip)
			if settings.Enabled && opts.Contains != nil && opts.Contains(ip) {
				blockedIP = true
			}
			blockedDomain := settings.Enabled && !IsAllowlisted(req.Context()) && opts.MatchDomain != nil && requestHasBlockedDomain(req, opts.MatchDomain)
			if !IsAllowlisted(req.Context()) && (blockedIP || blockedDomain) {
				if opts.OnBlocked != nil {
					opts.OnBlocked()
				}
				if opts.OnPolicyHit != nil {
					opts.OnPolicyHit()
				}
				if settings.LogBlocked && opts.Logf != nil {
					opts.Logf(ip, req.URL.Path)
				}
				if settings.Action == "drop" {
					dropConnection(w)
					return
				}
				response := apierror.New(apierror.CodeForbidden)
				if settings.RejectMessage != "" {
					response.Message = settings.RejectMessage
				}
				_ = apierror.SendError(w, response)
				return
			}
			next.ServeHTTP(w, req)
		})
	}
}

func requestHasBlockedDomain(req *http.Request, matches func(string) bool) bool {
	if origin := req.Header.Get("Origin"); origin != "" {
		if host := requestTargetHost(origin); host != "" && matches(host) {
			return true
		}
	} else if referer := req.Header.Get("Referer"); referer != "" {
		if host := requestTargetHost(referer); host != "" && matches(host) {
			return true
		}
	}
	for _, value := range req.URL.Query() {
		for _, item := range value {
			if blockedTargetValue(item, matches) {
				return true
			}
		}
	}
	if req.Body == nil {
		return false
	}
	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	req.Body = io.NopCloser(strings.NewReader(string(body)))
	if err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(strings.Split(req.Header.Get("Content-Type"), ";")[0])) {
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return false
		}
		for _, items := range values {
			for _, item := range items {
				if blockedTargetValue(item, matches) {
					return true
				}
			}
		}
	case "application/json":
		var payload any
		if json.Unmarshal(body, &payload) == nil && blockedJSONValue(payload, matches) {
			return true
		}
	}
	return false
}

func blockedJSONValue(value any, matches func(string) bool) bool {
	switch value := value.(type) {
	case map[string]any:
		for _, item := range value {
			if blockedJSONValue(item, matches) {
				return true
			}
		}
	case []any:
		for _, item := range value {
			if blockedJSONValue(item, matches) {
				return true
			}
		}
	case string:
		return blockedTargetValue(value, matches)
	}
	return false
}

func blockedTargetValue(value string, matches func(string) bool) bool {
	value = strings.TrimSpace(value)
	if at := strings.LastIndexByte(value, '@'); at > 0 {
		if matches(value[at+1:]) {
			return true
		}
	}
	if host := requestTargetHost(value); host != "" && matches(host) {
		return true
	}
	return false
}

func requestTargetHost(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Host == "" {
		return ""
	}
	return parsed.Host
}

func dropConnection(w http.ResponseWriter) {
	connection, _, err := http.NewResponseController(w).Hijack()
	if err == nil {
		_ = connection.Close()
		return
	}
	panic(http.ErrAbortHandler)
}

// IsAllowlisted reports whether the allow-list stage marked this request
// as coming from an explicitly trusted address.
func IsAllowlisted(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	marked, ok := ctx.Value(allowlistKey).(bool)
	return ok && marked
}

// passthrough is the identity middleware, returned by a stage that is
// switched off. Returning it rather than nil keeps New's argument list
// uniform and costs one function call per disabled stage.
func passthrough(next http.Handler) http.Handler {
	return next
}
