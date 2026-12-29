package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestLogSettingsAndFail2banPagesUseSessionForms(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	web := h.Web()
	base := h.config.AdminBasePath()
	get := httptest.NewRequest(http.MethodGet, base+"/logs/settings", nil)
	get.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	web.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="`+base+`/logs/settings"`) || !strings.Contains(page.Body.String(), `action="`+base+`/logs/test-format"`) || !strings.Contains(page.Body.String(), `value="fail2ban"`) || !strings.Contains(page.Body.String(), `name="log.protocol.dns.queries.file"`) || !strings.Contains(page.Body.String(), `name="service_id" value="dns"`) {
		t.Fatalf("GET log settings = %d body=%s", page.Code, page.Body.String())
	}
	csrf := csrfFromPage(t, page.Body.String())
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		values.Set("csrf_token", csrf)
		req := httptest.NewRequest(http.MethodPost, base+path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		req.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
		response := httptest.NewRecorder()
		web.ServeHTTP(response, req)
		return response
	}
	testResult := post("/logs/test-format", url.Values{"kind": {"access"}, "type": {"custom"}, "custom": {"{remote_ip} {request_id}"}})
	if testResult.Code != http.StatusOK || !strings.Contains(testResult.Body.String(), "192.0.2.1 sample-request-id") {
		t.Fatalf("POST log format test = %d body=%s", testResult.Code, testResult.Body.String())
	}
	protocolTest := post("/logs/test-format", url.Values{"kind": {"protocol"}, "service_id": {"dns"}, "log_id": {"queries"}, "type": {"json"}})
	if protocolTest.Code != http.StatusOK || !strings.Contains(protocolTest.Body.String(), `&#34;stream&#34;:&#34;queries&#34;`) {
		t.Fatalf("POST protocol format test = %d body=%s", protocolTest.Code, protocolTest.Body.String())
	}
	saved := post("/logs/settings", url.Values{"log.access.type": {"json"}, "log.access.custom": {"{remote_ip}"}, "log.compress": {"1"}, "log.protocol.dns.queries.file": {"queries-ui.log"}, "log.protocol.dns.queries.type": {"text"}, "log.syslog.enabled": {"0"}, "log.syslog.address": {""}, "log.syslog.transport": {"udp"}, "log.syslog.app_name": {"redxt"}, "log.syslog.facility": {"user"}, "log.syslog.forward_debug": {"0"}, "log.syslog.tls_verify_peer": {"1"}, "log.syslog.tls_ca_file": {""}, "log.syslog.tls_client_cert_file": {""}, "log.syslog.tls_client_key_file": {""}})
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != base+"/logs/settings?result=saved" || h.config.Logs.Access.Format != "json" || !h.config.Logs.Compress {
		t.Fatalf("POST log settings = %d location=%q config=%+v body=%s", saved.Code, saved.Header().Get("Location"), h.config.Logs, saved.Body.String())
	}
	if stream := h.config.Logs.Protocol["dns"]["queries"]; stream.Filename != "queries-ui.log" || stream.Format != "text" {
		t.Fatalf("protocol settings were not applied: %+v", stream)
	}
	fail2ban := httptest.NewRequest(http.MethodGet, base+"/logs/security/fail2ban", nil)
	fail2ban.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	fail2banPage := httptest.NewRecorder()
	web.ServeHTTP(fail2banPage, fail2ban)
	if fail2banPage.Code != http.StatusOK || !strings.Contains(fail2banPage.Body.String(), "Fail2ban") || !strings.Contains(fail2banPage.Body.String(), "fail2ban/download?part=filter") {
		t.Fatalf("GET Fail2ban page = %d body=%s", fail2banPage.Code, fail2banPage.Body.String())
	}
	h.config.Logs.Security.Format = "cef"
	fail2banPage = httptest.NewRecorder()
	web.ServeHTTP(fail2banPage, fail2ban)
	if fail2banPage.Code != http.StatusConflict {
		t.Fatalf("GET unavailable Fail2ban page = %d body=%s", fail2banPage.Code, fail2banPage.Body.String())
	}
}

func csrfFromPage(t *testing.T, body string) string {
	t.Helper()
	marker := `name="csrf_token" value="`
	start := strings.Index(body, marker)
	if start < 0 {
		t.Fatal("page has no CSRF token")
	}
	start += len(marker)
	end := strings.IndexByte(body[start:], '"')
	if end < 0 {
		t.Fatal("page has a malformed CSRF token")
	}
	return body[start : start+end]
}
