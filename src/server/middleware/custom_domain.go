package middleware

import (
	"context"
	"fmt"
	"html"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
)

// DomainRequestResolver resolves an incoming host to a claimed custom domain.
type DomainRequestResolver func(context.Context, string) (model.Domain, bool, error)

// CustomDomainOptions configures custom-domain request resolution.
type CustomDomainOptions struct {
	MainDomains       []string
	ProtectedPrefixes []string
	Gateway           http.Handler
	PurposeHandlers   map[string]http.Handler
	Resolve           DomainRequestResolver
}

type customDomainContextKey struct{}

// CustomDomainFromContext returns the safe custom-domain identity attached to
// a request. Secret tokens, provider credentials, and certificate material
// are deliberately excluded.
func CustomDomainFromContext(ctx context.Context) (model.Domain, bool) {
	domain, ok := ctx.Value(customDomainContextKey{}).(model.Domain)
	return domain, ok
}

// CustomDomain resolves non-application hosts before the main router so a
// claimed domain receives its owner context and an unclaimed host cannot
// fall through to unrelated application routes.
func CustomDomain(opts CustomDomainOptions) Middleware {
	if opts.Resolve == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	mainDomains := normalizedMainDomains(opts.MainDomains)
	protectedPrefixes := normalizedPathPrefixes(opts.ProtectedPrefixes)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := canonicalRequestHost(r.Host)
			if host == "" || isMainDomainHost(host, mainDomains) {
				next.ServeHTTP(w, r)
				return
			}
			domain, found, err := opts.Resolve(r.Context(), host)
			if err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			if !found {
				http.NotFound(w, r)
				return
			}
			if matchesProtectedPath(r.URL.Path, protectedPrefixes) {
				http.NotFound(w, r)
				return
			}
			if !domain.Servable() {
				writeCustomDomainStatus(w, domain)
				return
			}
			if !domain.SSLUsable(time.Now().UTC()) {
				writeCustomDomainSSLStatus(w)
				return
			}
			identity := model.Domain{
				ID: domain.ID, OwnerType: domain.OwnerType, OwnerID: domain.OwnerID,
				OrgID: domain.OrgID, Name: domain.Name, Purpose: domain.Purpose,
				VerificationStatus: domain.VerificationStatus, Status: domain.Status,
				SSLStatus: domain.SSLStatus,
			}
			if identity.Purpose == model.PurposeGateway && !gatewayDataPath(r.Method, r.URL.Path) {
				http.NotFound(w, r)
				return
			}
			ctx := context.WithValue(r.Context(), customDomainContextKey{}, identity)
			if identity.Purpose == model.PurposeParking && publicCustomDomainAssetRequest(r) {
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			if identity.Purpose == model.PurposeGateway {
				if strings.HasPrefix(r.URL.Path, "/api/") {
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				if opts.Gateway == nil {
					http.NotFound(w, r)
					return
				}
				opts.Gateway.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			if purposeHandler := opts.PurposeHandlers[identity.Purpose]; purposeHandler != nil {
				purposeHandler.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			if identity.Purpose != model.PurposeUI {
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func publicCustomDomainAssetRequest(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	return r.URL.Path == "/manifest.json" || r.URL.Path == "/sw.js" || strings.HasPrefix(r.URL.Path, "/static/")
}

func gatewayDataPath(method, path string) bool {
	if method != http.MethodGet {
		return false
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 3 && parts[0] == "api" {
		parts = parts[2:]
	}
	if len(parts) > 0 && parts[0] == "data" {
		parts = parts[1:]
	}
	return len(parts) == 2 && parts[0] != "" && parts[1] != ""
}

func writeCustomDomainSSLStatus(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Domain unavailable</title><main><h1>Domain unavailable</h1><p>The required TLS certificate is unavailable.</p></main></html>"))
}

func normalizedPathPrefixes(prefixes []string) []string {
	result := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		if prefix = strings.TrimSuffix(strings.TrimSpace(prefix), "/"); prefix != "" {
			result = append(result, prefix)
		}
	}
	return result
}

func matchesProtectedPath(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func normalizedMainDomains(domains []string) []string {
	result := make([]string, 0, len(domains))
	for _, domain := range domains {
		if canonical := canonicalRequestHost(domain); canonical != "" {
			result = append(result, canonical)
		}
	}
	return result
}

func canonicalRequestHost(raw string) string {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if split, _, err := net.SplitHostPort(host); err == nil {
		host = split
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return strings.TrimSuffix(host, ".")
}

func isMainDomainHost(host string, domains []string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	for _, domain := range domains {
		if host == domain {
			return true
		}
	}
	return false
}

func writeCustomDomainStatus(w http.ResponseWriter, domain model.Domain) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Domain unavailable</title><main><h1>Domain unavailable</h1><p>%s is %s.</p></main></html>", html.EscapeString(domain.Name), html.EscapeString(domain.Status))
}
