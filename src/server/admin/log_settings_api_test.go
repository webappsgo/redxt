package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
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
	if response := call(http.MethodGet, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"allowed_formats"`) || !strings.Contains(response.Body.String(), `"logging"`) || !strings.Contains(response.Body.String(), `"apache_common"`) || !strings.Contains(response.Body.String(), `"protocol.dns.queries"`) {
		t.Fatalf("GET log settings=%d: %s", response.Code, response.Body.String())
	}
	response := call(http.MethodPatch, `{"logging":{"access_log":{"format":"json","pattern":"{remote_ip}"},"compress":true,"syslog":{"address":"logs.example.test:514"}}}`)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH log settings=%d: %s", response.Code, response.Body.String())
	}
	if h.config.Logs.Access.Format != "json" || !h.config.Logs.Compress || !h.config.Logs.Syslog.Enabled {
		t.Fatalf("settings were not applied: %+v", h.config.Logs)
	}
	if got := strings.Join(audited, ","); got != "logging.access_log.format,logging.access_log.pattern,logging.compress,logging.syslog.address" {
		t.Fatalf("audited variables=%q", got)
	}
	if response := call(http.MethodPatch, `{"logging":{"unknown":true}}`); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "logging.unknown") {
		t.Fatalf("unknown key PATCH=%d: %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPatch, `{"log":{"access":{"type":"json"}}}`); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "log") {
		t.Fatalf("legacy log key PATCH=%d: %s", response.Code, response.Body.String())
	}
	if h.config.Logs.Access.Format != "json" || !h.config.Logs.Syslog.Enabled {
		t.Fatalf("invalid PATCH changed settings: %+v", h.config.Logs)
	}
	if response := call(http.MethodPatch, `{"logging":{"audit_log":{"format":"text"}}}`); response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "logging.audit_log.format") {
		t.Fatalf("invalid type PATCH=%d: %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPatch, `{"logging":{"access_log":{"format":"apache_common"}}}`); response.Code != http.StatusOK || h.config.Logs.Access.Format != "apache_common" {
		t.Fatalf("apache_common PATCH=%d format=%q body=%s", response.Code, h.config.Logs.Access.Format, response.Body.String())
	}
	response = call(http.MethodPatch, `{"logging":{"protocol":{"dns":{"queries":{"file":"queries-custom.log","format":"text"}}}}}`)
	if response.Code != http.StatusOK || h.config.Logs.Protocol["dns"]["queries"].Filename != "queries-custom.log" || h.config.Logs.Protocol["dns"]["queries"].Format != "text" {
		t.Fatalf("protocol PATCH=%d stream=%+v body=%s", response.Code, h.config.Logs.Protocol["dns"]["queries"], response.Body.String())
	}
	response = call(http.MethodPatch, `{"logging":{"protocol":{"dns":{"queries":{"file":"../outside.log"}}}}}`)
	if response.Code != http.StatusUnprocessableEntity || h.config.Logs.Protocol["dns"]["queries"].Filename != "queries-custom.log" {
		t.Fatalf("unsafe protocol PATCH=%d stream=%+v body=%s", response.Code, h.config.Logs.Protocol["dns"]["queries"], response.Body.String())
	}
}

func TestProtocolLogFormatSampleRequiresDeclaredStream(t *testing.T) {
	logs := config.DefaultConfig().Logs
	result, err := renderConfiguredLogSample(logTestRequest{Kind: "protocol", ServiceID: "dns", LogID: "queries", Type: "json"}, logs)
	if err != nil || result.Kind != "protocol" || !strings.Contains(result.Line, `"stream":"queries"`) {
		t.Fatalf("protocol sample = %+v, %v", result, err)
	}
	for _, input := range []logTestRequest{
		{Kind: "protocol", ServiceID: "dns", LogID: "missing", Type: "json"},
		{Kind: "protocol", ServiceID: "unknown", LogID: "queries", Type: "json"},
		{Kind: "access", ServiceID: "dns", LogID: "queries", Type: "json"},
	} {
		if _, err := renderConfiguredLogSample(input, logs); err == nil {
			t.Errorf("renderConfiguredLogSample(%+v) succeeded", input)
		}
	}
}

func TestProtocolLogFormatTestAPI(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	api := h.API(nil)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/logs/test-format"
	call := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	response := call(`{"kind":"protocol","service_id":"dns","log_id":"queries","type":"json"}`)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `\"stream\":\"queries\"`) {
		t.Fatalf("POST protocol log format test=%d: %s", response.Code, response.Body.String())
	}
	response = call(`{"kind":"protocol","service_id":"dns","log_id":"missing","type":"json"}`)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST undeclared protocol log format test=%d: %s", response.Code, response.Body.String())
	}
}
