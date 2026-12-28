package admin

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestTorAPIReadsAndPartiallyUpdatesEditableSettings(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/network/tor"
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	read := request(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"state": "not_installed"`) || !strings.Contains(read.Body.String(), `"allow_user_preference": true`) {
		t.Fatalf("GET Tor settings = %d: %s", read.Code, read.Body.String())
	}
	updated := request(http.MethodPatch, `{"enabled":false,"use_network":true}`)
	if updated.Code != http.StatusOK || h.config.Server.Tor.Enabled || !h.config.Server.Tor.UseNetwork || !h.config.Server.Tor.AllowUserPreference {
		t.Fatalf("PATCH Tor settings = %d config=%+v: %s", updated.Code, h.config.Server.Tor, updated.Body.String())
	}
	persisted, err := os.ReadFile(h.config.Path())
	if err != nil || !strings.Contains(string(persisted), "enabled: false") || !strings.Contains(string(persisted), "use_network: true") {
		t.Fatalf("Tor settings were not persisted: %s (error %v)", persisted, err)
	}
}

func TestTorAPIValidationNamesInvalidSetting(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/network/tor"
	req := httptest.NewRequest(http.MethodPatch, path, strings.NewReader(`{"use_network":"maybe"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	api.ServeHTTP(response, req)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"field": "use_network"`) || !strings.Contains(response.Body.String(), "Must be true or false") {
		t.Fatalf("invalid Tor setting = %d: %s", response.Code, response.Body.String())
	}
}
