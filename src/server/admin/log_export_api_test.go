package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadLogExportKeepsNewestMatches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.log")
	contents := strings.Join([]string{
		`{"time":"2026-01-02T00:00:00Z","msg":"first"}`,
		`{"time":"2026-01-02T00:01:00Z","msg":"second"}`,
		`{"time":"2026-01-02T00:02:00Z","msg":"third"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	entries, truncated, err := readLogExport(path, "", time.Time{}, time.Date(2026, 1, 2, 1, 0, 0, 0, time.UTC), 2)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated || len(entries) != 2 || !strings.Contains(entries[0].Line, "second") || !strings.Contains(entries[1].Line, "third") {
		t.Fatalf("readLogExport() = (%+v, %t), want newest two entries and truncation", entries, truncated)
	}
}

func TestLogLineTimeSupportsSyslogAndCEF(t *testing.T) {
	want := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, line := range []string{
		"<34>1 2026-01-02T03:04:05Z example.test redxt - - event",
		"CEF:0|webappsgo|redxt|1|x|event|5|rt=1767323045000 src=192.0.2.1",
	} {
		got, ok := logLineTime(line)
		if !ok || !got.Equal(want) {
			t.Errorf("logLineTime(%q) = (%s, %t), want %s", line, got, ok, want)
		}
	}
}

func TestRenderLogSampleValidatesKindFormatAndCustomVariables(t *testing.T) {
	result, err := renderLogSample(logTestRequest{Kind: "access", Type: "custom", Custom: "{remote_ip} {request_id}"})
	if err != nil || result.Line != "192.0.2.1 sample-request-id" {
		t.Fatalf("renderLogSample() = (%+v, %v)", result, err)
	}
	if result, err := renderLogSample(logTestRequest{Kind: "access", Type: "apache_common"}); err != nil || !strings.HasSuffix(result.Line, `"sample-request-id"`) {
		t.Fatalf("apache_common sample = (%+v, %v)", result, err)
	}
	for _, input := range []logTestRequest{
		{Kind: "server", Type: "apache"},
		{Kind: "security", Type: "custom", Custom: "{time}"},
		{Kind: "access", Type: "custom", Custom: "{client_secret}"},
	} {
		if _, err := renderLogSample(input); err == nil {
			t.Errorf("renderLogSample(%+v) succeeded", input)
		}
	}
}

func TestSessionLogExportStreamsFilteredNDJSON(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	h.logRoot = t.TempDir()
	path := filepath.Join(h.logRoot, "access.log")
	lines := strings.Join([]string{
		`{"time":"2026-01-02T00:00:00Z","msg":"match first"}`,
		`{"time":"2026-01-02T00:01:00Z","msg":"skip"}`,
		`{"time":"2026-01-02T00:02:00Z","msg":"match newest"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	var audited bool
	h.audit = func(event, actor string, details map[string]any, success bool) {
		audited = event == "log.exported" && actor != "" && success && details["count"] == 1
	}
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/logs/access/export?format=json&q=match&limit=1", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/x-ndjson" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Export-Truncated") != "true" || !audited {
		t.Fatalf("GET session export = %d headers=%v audited=%t body=%s", response.Code, response.Header(), audited, response.Body.String())
	}
	var exported map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	entry, ok := exported["entry"].(map[string]any)
	if !ok || entry["msg"] != "match newest" {
		t.Fatalf("exported NDJSON entry = %#v", exported)
	}
}

func TestProtocolLogExportResolvesDeclaredDNSStream(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	h.logRoot = t.TempDir()
	path := filepath.Join(h.logRoot, "dns-queries.log")
	if err := os.WriteFile(path, []byte(`{"time":"2026-01-02T00:00:00Z","msg":"DNS query completed"}`+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/logs/protocol.dns.queries/export?format=json", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/x-ndjson" || !strings.Contains(response.Body.String(), "DNS query completed") {
		t.Fatalf("GET protocol log export=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}
