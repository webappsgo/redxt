package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestLogSettingsAPIValidatesAndSaves(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	var audited []string
	h.audit = func(event, _ string, details map[string]any, success bool) {
		if event != "config.updated" || !success {
			t.Fatalf("audit event=%q success=%t", event, success)
		}
		audited, _ = details["variables"].([]string)
	}
	api := h.API(nil)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/logs/settings"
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
	if response := call(http.MethodGet, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"allowed_types"`) || !strings.Contains(response.Body.String(), `"apache_common"`) {
		t.Fatalf("GET log settings=%d: %s", response.Code, response.Body.String())
	}
	response := call(http.MethodPatch, `{"log":{"access":{"type":"json","custom":"{remote_ip}"},"compress":true,"syslog":{"enabled":true,"address":"logs.example.test:514"}}}`)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH log settings=%d: %s", response.Code, response.Body.String())
	}
	if h.config.Logs.Access.Format != "json" || !h.config.Logs.Compress || !h.config.Logs.Syslog.Enabled {
		t.Fatalf("settings were not applied: %+v", h.config.Logs)
	}
	if got := strings.Join(audited, ","); got != "log.access.custom,log.access.type,log.compress,log.syslog.address,log.syslog.enabled" {
		t.Fatalf("audited variables=%q", got)
	}
	if response := call(http.MethodPatch, `{"log":{"unknown":true}}`); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "log.unknown") {
		t.Fatalf("unknown key PATCH=%d: %s", response.Code, response.Body.String())
	}
	if h.config.Logs.Access.Format != "json" || !h.config.Logs.Syslog.Enabled {
		t.Fatalf("invalid PATCH changed settings: %+v", h.config.Logs)
	}
	if response := call(http.MethodPatch, `{"log":{"audit":{"type":"text"}}}`); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "log.audit.type") {
		t.Fatalf("invalid type PATCH=%d: %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPatch, `{"log":{"access":{"type":"apache_common"}}}`); response.Code != http.StatusOK || h.config.Logs.Access.Format != "apache_common" {
		t.Fatalf("apache_common PATCH=%d format=%q body=%s", response.Code, h.config.Logs.Access.Format, response.Body.String())
	}
}
