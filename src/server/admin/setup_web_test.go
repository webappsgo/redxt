package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSetupWebTokenPostRendersFirstStepAtSameURL(t *testing.T) {
	h, _, setupToken := newTestHandler(t, nil)
	web := h.Web()
	path := h.config.AdminBasePath() + "/setup"
	page := httptest.NewRecorder()
	web.ServeHTTP(page, httptest.NewRequest(http.MethodGet, path, nil))
	if page.Code != http.StatusOK {
		t.Fatalf("setup page status = %d, want %d", page.Code, http.StatusOK)
	}
	if !strings.Contains(page.Body.String(), `name="setup_token"`) || strings.Contains(page.Body.String(), `name="csrf_token"`) {
		t.Fatalf("initial token form must carry the token and omit a CSRF field: %s", page.Body.String())
	}
	if strings.Contains(page.Body.String(), "?token=") || strings.Contains(page.Body.String(), "localStorage") {
		t.Fatalf("setup page must not put the setup token in a URL or browser storage")
	}

	form := url.Values{"setup_token": {setupToken}}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	web.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("verify setup token status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `action="`+path+`/account"`) || !strings.Contains(response.Body.String(), `name="csrf_token"`) {
		t.Fatalf("verified setup page must render the account form at the documented route: %s", response.Body.String())
	}
}

func TestSetupWebActionRoutesAreMounted(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	web := h.Web()
	base := h.config.AdminBasePath()
	for _, action := range []string{
		"setup",
		"setup/account",
		"setup/token",
		"setup/config",
		"setup/security",
		"setup/totp/setup",
		"setup/totp/verify",
		"setup/totp/recovery-keys/ack",
		"setup/services",
		"setup/complete",
	} {
		form := url.Values{"setup_token": {"invalid-setup-token"}}
		request := httptest.NewRequest(http.MethodPost, base+"/"+action, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		web.ServeHTTP(response, request)
		if response.Code == http.StatusNotFound {
			t.Errorf("documented setup action %q is not mounted", action)
		}
	}
}
