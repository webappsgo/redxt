package handler

import (
	"errors"
	htmltemplate "html/template"
	"net"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/common/markdown"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/store"
)

const maxDDNSParkingPageBytes = 256 * 1024

var ddnsParkingPage = htmltemplate.Must(htmltemplate.New("ddns-parking").Parse(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>{{.Hostname}}</title>
  <link rel="stylesheet" href="/static/css/public.css">
</head>
<body>
  <main id="main" class="public-main">
    <h1>This hostname is parked</h1>
    {{.Body}}
  </main>
</body>
</html>`))

// DDNSParkingMiddleware serves the configured parking page only for a
// registered, parked hostname under an enabled DDNS parent zone.
func DDNSParkingMiddleware(cfg *config.Config, hosts *store.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hostname := canonicalParkingHost(r.Host)
			if cfg == nil || hosts == nil || hostname == "" || !isDDNSParentHost(hostname, cfg.Server.Features.DDNS.ParentZones) {
				next.ServeHTTP(w, r)
				return
			}
			host, err := hosts.DDNSHostByHostname(r.Context(), hostname+".")
			if errors.Is(err, store.ErrNotFound) {
				next.ServeHTTP(w, r)
				return
			}
			if err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			if !host.Parked || host.Suspended {
				http.NotFound(w, r)
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			body := htmltemplate.HTML("<p>This hostname is parked.</p>")
			if host.ParkingPage != "" && len(host.ParkingPage) <= maxDDNSParkingPageBytes {
				body = markdown.Render(host.ParkingPage, 2)
			}
			if err := ddnsParkingPage.Execute(w, struct {
				Hostname string
				Body     htmltemplate.HTML
			}{Hostname: hostname, Body: body}); err != nil {
				return
			}
		})
	}
}

func canonicalParkingHost(raw string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func isDDNSParentHost(host string, parents []string) bool {
	for _, parent := range parents {
		parent = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(parent), "."))
		if parent != "" && host != parent && strings.HasSuffix(host, "."+parent) {
			return true
		}
	}
	return false
}
