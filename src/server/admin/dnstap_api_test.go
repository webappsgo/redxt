package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

func TestDNSDnstapAPIValidatesPersistsAndAppliesSettings(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	var applied config.DNSDnstap
	h.dnsDnstapSettingsChanged = func(settings config.DNSDnstap) { applied = settings }
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/dns/dnstap"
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
	if got := request(http.MethodPatch, `{"enabled":true,"socket":"../outside.sock"}`); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid socket PATCH = %d: %s", got.Code, got.Body.String())
	}
	if h.config.DNS.Dnstap.Enabled {
		t.Fatal("invalid candidate changed the active settings")
	}
	updated := request(http.MethodPatch, `{"enabled":true,"socket":"siem.sock"}`)
	want := config.DNSDnstap{Enabled: true, Socket: "siem.sock"}
	if updated.Code != http.StatusOK || h.config.DNS.Dnstap != want || applied != want {
		t.Fatalf("valid PATCH = %d, config=%+v applied=%+v: %s", updated.Code, h.config.DNS.Dnstap, applied, updated.Body.String())
	}
	read := request(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"enabled": true`) || !strings.Contains(read.Body.String(), `"socket": "siem.sock"`) {
		t.Fatalf("GET settings = %d: %s", read.Code, read.Body.String())
	}
}
