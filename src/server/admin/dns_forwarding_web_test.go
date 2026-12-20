package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestDNSForwardingPageSavesRulesWithoutJavaScript(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	var applied []dns.ConditionalForwardRule
	var appliedGroups []dns.ClientGroupForwardRule
	h.dnsConditionalForwardRulesChanged = func(rules []dns.ConditionalForwardRule) {
		applied = append([]dns.ConditionalForwardRule(nil), rules...)
	}
	h.dnsClientGroupForwardRulesChanged = func(rules []dns.ClientGroupForwardRule) {
		appliedGroups = append([]dns.ClientGroupForwardRule(nil), rules...)
	}
	web := h.Web()
	base := h.config.AdminBasePath() + "/dns/forwarding"
	get := httptest.NewRequest(http.MethodGet, base, nil)
	get.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	web.ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Conditional DNS forwarding") || !strings.Contains(page.Body.String(), "name=\"rules_json\"") || !strings.Contains(page.Body.String(), "name=\"groups_json\"") {
		t.Fatalf("GET DNS forwarding page = %d body=%s", page.Code, page.Body.String())
	}
	marker := `name="csrf_token" value="`
	start := strings.Index(page.Body.String(), marker)
	if start < 0 {
		t.Fatal("DNS forwarding form has no CSRF token")
	}
	csrfStart := start + len(marker)
	csrfEnd := strings.Index(page.Body.String()[csrfStart:], `"`)
	if csrfEnd < 0 {
		t.Fatal("DNS forwarding form has a malformed CSRF token")
	}
	csrf := page.Body.String()[csrfStart : csrfStart+csrfEnd]
	rules := `[{"match_type":"domain","match_value":"example.internal","primary":{"profile":"cloudflare-standard","transport":"tls"},"secondary":{"profile":"google","transport":"https"}}]`
	groups := `[{"name":"office","match_type":"subnet","match_value":"192.168.4.0/24","enabled":true,"primary":{"profile":"cloudflare-standard","transport":"tls"},"secondary":{"profile":"google","transport":"https"}}]`
	form := url.Values{"csrf_token": {csrf}, "rules_json": {rules}, "groups_json": {groups}}
	post := httptest.NewRequest(http.MethodPost, base, strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	post.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	response := httptest.NewRecorder()
	web.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != base+"?result=saved" || len(applied) != 1 || applied[0].MatchValue != "example.internal." || len(appliedGroups) != 1 || appliedGroups[0].Name != "office" {
		t.Fatalf("POST DNS forwarding page = %d location=%q active=%+v groups=%+v body=%s", response.Code, response.Header().Get("Location"), applied, appliedGroups, response.Body.String())
	}
}
