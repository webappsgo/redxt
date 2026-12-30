package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/template"
)

func TestComponentGalleryRequiresOperatorBearerAndRendersSharedPatterns(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Token = "operator-test-token"
	pages, err := template.New()
	if err != nil {
		t.Fatalf("load templates: %v", err)
	}
	handler := NewComponentGalleryHandler(cfg, pages)

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/debug/components", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	request := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authorized status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatalf("gallery headers = %v", response.Header())
	}
	body := response.Body.String()
	if strings.Contains(body, `action="/server/announcements/dismiss"`) || !strings.Contains(body, `class="site-banner-close" aria-hidden="true">×</span>`) {
		t.Fatal("gallery banner close example must be visual only")
	}
	for _, variant := range []string{`data-theme="dark" dir="ltr"`, `data-theme="dark" dir="rtl"`, `data-theme="light" dir="ltr"`, `data-theme="light" dir="rtl"`} {
		if !strings.Contains(body, variant) {
			t.Errorf("gallery is missing theme/direction variant %s", variant)
		}
	}
	for _, class := range []string{`class="btn btn-icon"`, `class="input input-lg"`, `class="toggle toggle-lg"`, `data-indeterminate`, `class="tile tile-xl"`, `class="badge badge-production"`, `class="alert alert-error"`, `class="toast toast-error"`, `data-dialog-open=`, `popovertarget=`, `class="data-table data-table-sm"`, `class="site-banner site-banner-success"`, `class="site-header"`, `class="site-footer"`, `class="search-form"`, `class="filter-bar"`, `class="result-list"`, `class="pagination"`, `class="stats-grid grid"`, `class="tag-list"`, `class="progress progress-lg"`} {
		if !strings.Contains(body, class) {
			t.Errorf("gallery is missing shared pattern %s", class)
		}
	}
}
