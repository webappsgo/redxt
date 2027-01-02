package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

func TestAdminSettingsEditsOrganizationTokenMaximumLifetime(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	path := h.config.AdminBasePath() + "/settings"
	session := &http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken}

	page := httptest.NewRequest(http.MethodGet, path, nil)
	page.AddCookie(session)
	pageResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK ||
		!strings.Contains(pageResponse.Body.String(), `name="org_tokens_max_expiry"`) ||
		!strings.Contains(pageResponse.Body.String(), `org.tokens.max_expiry`) {
		t.Fatalf("settings page missing organization token lifetime and source: status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}

	form := url.Values{"org_tokens_max_expiry": {"10d"}}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(session)
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("save organization token lifetime: status=%d body=%s", response.Code, response.Body.String())
	}
	if got := h.config.Server.Orgs.Tokens.MaxExpiry.Duration(); got != 10*24*time.Hour {
		t.Fatalf("saved organization token maximum = %s, want 10d", got)
	}

	form.Set("org_tokens_max_expiry", "12h")
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(session)
	response = httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid organization token lifetime: status=%d body=%s", response.Code, response.Body.String())
	}
	if got := h.config.Server.Orgs.Tokens.MaxExpiry; got != config.Duration(10*24*time.Hour) {
		t.Fatalf("invalid lifetime changed config to %s", got)
	}
}
