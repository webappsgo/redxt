package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestURLSettingsAdminFormReadsSavesAndValidates(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	mux := h.Web()
	path := h.config.AdminBasePath() + "/url"
	get := httptest.NewRequest(http.MethodGet, path, nil)
	get.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	mux.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="public_origin"`) || !strings.Contains(page.Body.String(), `name="sample_window"`) {
		t.Fatalf("GET URL settings = %d: %s", page.Code, page.Body.String())
	}
	form := url.Values{
		"public_origin": {"https://admin.example.com"}, "learning": {"on"}, "min_samples": {"4"},
		"sample_window": {"10m"}, "log_changes": {"on"}, "live_reload": {"on"},
	}
	post := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	saved := httptest.NewRecorder()
	mux.ServeHTTP(saved, post)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != path+"?saved=1" {
		t.Fatalf("POST URL settings = %d location=%q body=%s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	if h.config.Server.PublicOrigin != "https://admin.example.com" || h.config.Server.URLDetection.MinSamples != 4 || h.config.Server.URLDetection.SampleWindow.Duration().String() != "10m0s" {
		t.Fatalf("saved URL settings: origin=%q detection=%+v", h.config.Server.PublicOrigin, h.config.Server.URLDetection)
	}
	form.Set("public_origin", "https://admin.example.com/path")
	post = httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	invalid := httptest.NewRecorder()
	mux.ServeHTTP(invalid, post)
	if invalid.Code != http.StatusUnprocessableEntity || !strings.Contains(invalid.Body.String(), "server.public_origin") {
		t.Fatalf("invalid URL settings = %d: %s", invalid.Code, invalid.Body.String())
	}
	if h.config.Server.PublicOrigin != "https://admin.example.com" {
		t.Fatalf("invalid form changed public origin to %q", h.config.Server.PublicOrigin)
	}
}
