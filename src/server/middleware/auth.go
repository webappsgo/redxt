package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/urlvars"
)

// authKey stores the resolved identity in a request context.
var authKey = contextKey{name: "auth"}

// Authenticated subject kinds.
const (
	// SubjectAdmin is a Server Admin, who manages the application.
	SubjectAdmin = "admin"
	// SubjectUser is a Regular User, an end user of the application.
	SubjectUser = "user"
	// SubjectService is a machine caller using a service token.
	SubjectService = "service"
	// SubjectOrganization is a token owned by an organization.
	SubjectOrganization = "organization"
)

// AuthInfo describes the identity behind a request.
//
// It never carries the credential itself. The token is verified once, in
// the Verifier, and is not propagated: a value that reaches a handler
// eventually reaches a log, and PART 11 forbids a raw token appearing in
// one.
type AuthInfo struct {
	// Subject is the account identifier.
	Subject string
	// Kind is SubjectAdmin, SubjectUser, SubjectService or SubjectOrganization.
	Kind string
	// Source names where the credential came from, as reported by
	// urlvars.AuthToken — a header name, "Authorization Bearer", or
	// "query:token". It is safe to log; it contains no secret.
	Source string
	// Scopes are the permissions the credential grants.
	Scopes []string
	// TokenScope and TokenOwnerType retain non-secret token policy for
	// transports such as MCP that expose a filtered view of REST routes.
	TokenScope     string
	TokenOwnerType string
	// TokenRole is the role granted to a user token after it is capped to
	// the owner's current organization membership.
	TokenRole string
	// TokenID is the non-secret database identifier of an authenticated token.
	TokenID int64
	// TokenCapability narrows a bearer token to one additional operation.
	TokenCapability string
	// SessionID identifies the browser session when the credential was a
	// session cookie, and is "" otherwise.
	SessionID string
	// MustChangePassword keeps an expired or otherwise restricted account
	// from reaching routes outside the forced password-change flow.
	MustChangePassword bool
	// CredentialBinding is a non-secret fingerprint unique to this session
	// or API token. Sensitive identity proofs bind to this exact credential.
	CredentialBinding string
}

// HasScope reports whether the identity holds scope.
func (a AuthInfo) HasScope(scope string) bool {
	for _, held := range a.Scopes {
		if held == scope {
			return true
		}
	}
	return false
}

// IsToken reports whether this identity came from an API token rather than
// a browser session.
func (a AuthInfo) IsToken() bool {
	return a.SessionID == "" && a.TokenOwnerType != ""
}

// TokenVerifier turns a credential into an identity.
//
// VerifyToken receives the raw credential and the source urlvars
// reported it came from. VerifySession receives a session cookie value.
// Both return ok=false for a credential that does not resolve; neither
// distinguishes "no such account" from "wrong secret", because PART 11
// forbids telling a caller which half of a failed login was wrong.
//
// The implementation compares hashes, never plaintext: passwords are
// Argon2id and tokens are SHA-256, per PART 11.
type TokenVerifier interface {
	VerifyToken(ctx context.Context, token, source string) (AuthInfo, bool)
	VerifyTokenReadOnly(ctx context.Context, token, source string) (AuthInfo, bool)
	VerifySession(ctx context.Context, cookieName, value string) (AuthInfo, bool)
	VerifySessionReadOnly(ctx context.Context, cookieName, value string) (AuthInfo, bool)
}

// AuthOptions configures the PART 12 authentication stage.
type AuthOptions struct {
	// AllowContextIdentity trusts an identity attached by an in-process
	// authenticated transport before this chain. It must not be enabled for
	// handlers that accept identities from untrusted callers.
	AllowContextIdentity bool

	// Verifier resolves credentials. Nil leaves every request
	// unauthenticated, which is the correct state before the account
	// store is wired up: handlers still guard themselves.
	Verifier TokenVerifier

	// SessionCookieNames are the cookies that may carry a session, in
	// priority order.
	SessionCookieNames []string

	// IsPublicPath reports whether a path is reachable without
	// credentials. Nil treats every path as public, so this stage
	// refuses nothing on its own.
	IsPublicPath func(path string) bool
}

// Auth returns the PART 12 authentication middleware.
//
// It resolves a credential — a session cookie first, then any of the
// PART 8 token sources through urlvars.AuthToken — and attaches the
// resulting identity to the request context. It does not authorize:
// deciding whether an identity may perform an action belongs to the
// handler, which knows what the action is.
//
// An unauthenticated request to a public route passes through untouched,
// with no identity attached and no header rewritten. Only a
// non-public route with no valid credential is refused, with the PART 14
// UNAUTHORIZED envelope and no hint about why: an invalid token, an
// expired token and an unknown account produce byte-identical responses.
func Auth(opts AuthOptions) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if opts.AllowContextIdentity {
				if _, ok := AuthFromContext(req.Context()); ok {
					next.ServeHTTP(w, req)
					return
				}
			}
			if info, ok := resolveIdentity(opts, req); ok {
				if info.MustChangePassword && !requiredPasswordChangePath(req.URL.Path, req.Method) {
					if strings.Contains(req.URL.Path, "/api/") {
						_ = apierror.SendErrorCode(w, apierror.CodeForbidden)
					} else {
						http.Redirect(w, req, "/server/auth/password/change-required", http.StatusSeeOther)
					}
					return
				}
				next.ServeHTTP(w, withValue(req, authKey, info))
				return
			}
			if opts.IsPublicPath == nil || opts.IsPublicPath(req.URL.Path) {
				next.ServeHTTP(w, req)
				return
			}
			_ = apierror.SendErrorCode(w, apierror.CodeUnauthorized)
		})
	}
}

func requiredPasswordChangePath(path, method string) bool {
	path = strings.TrimSuffix(path, "/")
	if method == http.MethodPost && (strings.HasSuffix(path, "/server/auth/logout") || strings.HasSuffix(path, "/server/auth/password/change-required")) {
		return true
	}
	return method == http.MethodGet && path == "/server/auth/password/change-required"
}

// resolveIdentity tries the session cookies and then the PART 8 token
// sources, returning the first identity that verifies.
func resolveIdentity(opts AuthOptions, req *http.Request) (AuthInfo, bool) {
	if opts.Verifier == nil {
		return AuthInfo{}, false
	}
	ctx := req.Context()

	for _, name := range opts.SessionCookieNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		cookie, err := req.Cookie(name)
		if err != nil || cookie.Value == "" {
			continue
		}
		if req.Method != http.MethodGet {
			if info, ok := opts.Verifier.VerifySessionReadOnly(ctx, name, cookie.Value); ok {
				return info, true
			}
		} else if info, ok := opts.Verifier.VerifySession(ctx, name, cookie.Value); ok {
			return info, true
		}
	}

	token, source := urlvars.AuthToken(req)
	if token == "" {
		return AuthInfo{}, false
	}
	if req.Method == http.MethodGet || req.Method == http.MethodHead || req.Method == http.MethodOptions {
		return opts.Verifier.VerifyTokenReadOnly(ctx, token, source)
	}
	return opts.Verifier.VerifyToken(ctx, token, source)
}

func resolveIdentityReadOnly(opts AuthOptions, req *http.Request) (AuthInfo, bool) {
	if opts.AllowContextIdentity {
		if info, ok := AuthFromContext(req.Context()); ok {
			return info, true
		}
	}
	if opts.Verifier == nil {
		return AuthInfo{}, false
	}
	for _, name := range opts.SessionCookieNames {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		cookie, err := req.Cookie(name)
		if err != nil || cookie.Value == "" {
			continue
		}
		if info, ok := opts.Verifier.VerifySessionReadOnly(req.Context(), name, cookie.Value); ok {
			return info, true
		}
	}
	token, source := urlvars.AuthToken(req)
	if token == "" {
		return AuthInfo{}, false
	}
	return opts.Verifier.VerifyTokenReadOnly(req.Context(), token, source)
}

// AuthFromContext returns the identity the Auth stage resolved, and
// whether the request was authenticated at all.
func AuthFromContext(ctx context.Context) (AuthInfo, bool) {
	if ctx == nil {
		return AuthInfo{}, false
	}
	info, ok := ctx.Value(authKey).(AuthInfo)
	return info, ok
}

// WithAuthInfo attaches an identity already resolved by a TokenVerifier.
// It lets an authenticated transport dispatch through the same API
// handlers without passing or logging the credential itself.
func WithAuthInfo(req *http.Request, info AuthInfo) *http.Request {
	return withValue(req, authKey, info)
}
