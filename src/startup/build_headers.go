package startup

import (
	"bufio"
	"net"
	"net/http"
	"strings"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
)

func withBuildHeaders(cfg *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Build", version.AssetStamp())
		next.ServeHTTP(&buildHeaderWriter{ResponseWriter: w, request: r, config: cfg}, r)
	})
}

type buildHeaderWriter struct {
	http.ResponseWriter
	request *http.Request
	config  *config.Config
	wrote   bool
}

func (w *buildHeaderWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	if strings.HasPrefix(strings.ToLower(w.Header().Get("Content-Type")), "text/html") {
		stamp := version.AssetStamp()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("ETag", `"`+stamp+`"`)
		w.Header().Add("Set-Cookie", (&http.Cookie{Name: "redxt_build", Value: stamp, Path: "/", MaxAge: 31536000, Secure: true, SameSite: http.SameSiteLaxMode}).String())
		if hasCookie(w.request, w.config.Server.Session.Admin.CookieName) || hasCookie(w.request, w.config.Server.Session.User.CookieName) {
			w.Header().Del("X-Offline-Cache")
			w.Header().Set("Cache-Control", "private, no-store")
		}
		if status < 200 || status >= 300 {
			w.Header().Del("X-Offline-Cache")
		}
		if isTopLevelNavigation(w.request) && status >= 200 && status < 300 {
			if cookie, err := w.request.Cookie("redxt_build"); err == nil && cookie.Value != stamp {
				w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
			}
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *buildHeaderWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *buildHeaderWriter) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *buildHeaderWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (w *buildHeaderWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func hasCookie(r *http.Request, name string) bool {
	if name == "" {
		return false
	}
	_, err := r.Cookie(name)
	return err == nil
}

func isTopLevelNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	dest, mode := r.Header.Get("Sec-Fetch-Dest"), r.Header.Get("Sec-Fetch-Mode")
	return (dest == "" && mode == "") || (dest == "document" && mode == "navigate")
}
