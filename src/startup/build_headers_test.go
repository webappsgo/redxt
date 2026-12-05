package startup

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
)

func TestBuildHeadersStampHTMLAndPurgeOnlyEligibleNavigation(t *testing.T) {
	cfg := config.DefaultConfig()
	h := withBuildHeaders(cfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Offline-Cache", "public")
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.AddCookie(&http.Cookie{Name: "redxt_build", Value: "old"})
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if res.Header().Get("X-Build") != version.AssetStamp() || res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("ETag") == "" {
		t.Fatalf("HTML build headers: %v", res.Header())
	}
	if res.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("purge header = %q", res.Header().Get("Clear-Site-Data"))
	}
	if got := res.Header().Get("X-Offline-Cache"); got != "public" {
		t.Fatalf("public marker = %q", got)
	}
	cookies := res.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "redxt_build" || cookies[0].Value != version.AssetStamp() || !cookies[0].Secure {
		t.Fatalf("build cookie = %#v", cookies)
	}
}

func TestBuildHeadersNeverMarkSessionHTMLOfflineOrPurgeErrors(t *testing.T) {
	cfg := config.DefaultConfig()
	h := withBuildHeaders(cfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Offline-Cache", "public")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: cfg.Server.Session.User.CookieName, Value: "session"})
	req.AddCookie(&http.Cookie{Name: "redxt_build", Value: "old"})
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if got := res.Header().Get("X-Offline-Cache"); got != "" {
		t.Fatalf("private/error page retained offline marker %q", got)
	}
	if got := res.Header().Get("Clear-Site-Data"); got != "" {
		t.Fatalf("error response purged site data %q", got)
	}
	if got := res.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("private cache policy = %q", got)
	}
}
