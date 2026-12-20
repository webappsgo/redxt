package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestURLSettingsAPIReadsValidatesAndSavesPublicOrigin(t *testing.T) {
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
	if response := call(http.MethodPatch, `{"server":{"public_origin":"https://app.example.com","url_detection":{"learning":false,"min_samples":4,"sample_window":"10m","log_changes":false,"live_reload":false}}}`); response.Code != http.StatusOK {
		t.Fatalf("PATCH public origin = %d: %s", response.Code, response.Body.String())
	}
	wantAudit := []string{"server.public_origin", "server.url_detection.learning", "server.url_detection.min_samples", "server.url_detection.sample_window", "server.url_detection.log_changes", "server.url_detection.live_reload"}
	if strings.Join(auditedVariables, ",") != strings.Join(wantAudit, ",") {
		t.Fatalf("audited URL settings = %v, want %v", auditedVariables, wantAudit)
	}
	if got := h.config.Server.PublicOrigin; got != "https://app.example.com" {
		t.Fatalf("server.public_origin = %q", got)
	}
	if settings := h.config.Server.URLDetection; settings.Learning || settings.MinSamples != 4 || settings.SampleWindow.Duration().String() != "10m0s" || settings.LogChanges || settings.LiveReload {
		t.Fatalf("server.url_detection = %+v", settings)
	}
	if proto, _, _ := h.publicURLs.URLVars(nil); proto != "https" {
		t.Fatalf("resolver scheme = %q, want https after save", proto)
	}
	if response := call(http.MethodGet, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"settings"`) || !strings.Contains(response.Body.String(), "https://app.example.com") || !strings.Contains(response.Body.String(), `"sample_window": "10m0s"`) {
		t.Fatalf("GET URL settings = %d: %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPatch, `{"server":{"detected_domains":["bad.example"]}}`); response.Code != http.StatusBadRequest {
		t.Fatalf("PATCH readonly URL setting = %d: %s", response.Code, response.Body.String())
	}
	oldRoute := httptest.NewRequest(http.MethodGet, h.config.APIBasePath()+h.config.AdminBasePath()+"/url", nil)
	oldRoute.Header.Set("Authorization", "Bearer "+token)
	oldRouteResponse := httptest.NewRecorder()
	api.ServeHTTP(oldRouteResponse, oldRoute)
	if oldRouteResponse.Code != http.StatusNotFound {
		t.Fatalf("legacy URL settings route = %d, want 404", oldRouteResponse.Code)
	}
	if response := call(http.MethodPatch, `{"server":{"public_origin":"https://app.example.com/path"}}`); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "server.public_origin") {
		t.Fatalf("invalid PATCH = %d: %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPatch, `{"server":{"url_detection":{"min_samples":0}}}`); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "server.url_detection.min_samples") {
		t.Fatalf("invalid URL detection PATCH = %d: %s", response.Code, response.Body.String())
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
