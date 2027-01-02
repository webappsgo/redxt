package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestURLSettingsAPIOnlyChangesPublicOrigin(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	var auditedVariables []string
	h.audit = func(event, _ string, details map[string]any, success bool) {
		if event != "config.updated" || !success {
			t.Fatalf("URL settings audit = %q success=%t", event, success)
		}
		auditedVariables, _ = details["variables"].([]string)
	}
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/url/settings"
	call := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	if response := call(http.MethodPatch, `{"server":{"public_origin":"https://app.example.com"}}`); response.Code != http.StatusOK {
		t.Fatalf("PATCH public origin = %d: %s", response.Code, response.Body.String())
	}
	if strings.Join(auditedVariables, ",") != "server.public_origin" {
		t.Fatalf("audited URL settings = %v", auditedVariables)
	}
	if got := h.config.Server.PublicOrigin; got != "https://app.example.com" {
		t.Fatalf("server.public_origin = %q", got)
	}
	if proto, _, _ := h.publicURLs.URLVars(nil); proto != "https" {
		t.Fatalf("resolver scheme = %q, want https after save", proto)
	}
	if response := call(http.MethodGet, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"settings"`) || !strings.Contains(response.Body.String(), "https://app.example.com") || !strings.Contains(response.Body.String(), `"detected_domains"`) || !strings.Contains(response.Body.String(), `"inferred_wildcard"`) {
		t.Fatalf("GET URL settings = %d: %s", response.Code, response.Body.String())
	}
	for _, readonlyPatch := range []string{
		`{"server":{"detected_domains":["bad.example"]}}`,
		`{"server":{"url_detection":{"learning":false}}}`,
	} {
		if response := call(http.MethodPatch, readonlyPatch); response.Code != http.StatusBadRequest {
			t.Fatalf("PATCH readonly URL setting = %d: %s", response.Code, response.Body.String())
		}
	}
	if response := call(http.MethodPatch, `{"server":{"public_origin":"https://app.example.com/path"}}`); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "server.public_origin") {
		t.Fatalf("invalid PATCH = %d: %s", response.Code, response.Body.String())
	}
	if got := h.config.Server.PublicOrigin; got != "https://app.example.com" {
		t.Fatalf("invalid PATCH changed server.public_origin to %q", got)
	}
	if response := call(http.MethodPatch, `{"server":{"public_origin":""}}`); response.Code != http.StatusOK {
		t.Fatalf("clear public origin = %d: %s", response.Code, response.Body.String())
	}
	if got := h.config.Server.PublicOrigin; got != "" {
		t.Fatalf("cleared server.public_origin = %q, want empty", got)
	}
}
