package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/security"
)

func TestDNSClientGroupsAPIReplacesGroupsAndAppliesOverrides(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	var applied []dns.ClientGroupForwardRule
	h.dnsClientGroupForwardRulesChanged = func(rules []dns.ClientGroupForwardRule) {
		applied = append([]dns.ClientGroupForwardRule(nil), rules...)
	}
	api := jsonAPIForTest(h)
	endpoint := h.config.APIBasePath() + h.config.AdminBasePath() + "/dns/client-groups"
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, endpoint, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	input := `{"groups":[{"name":"office","match_type":"subnet","match_value":"192.168.4.0/24","primary":{"profile":"cloudflare-standard","transport":"tls"},"secondary":{"profile":"google","transport":"https"}}]}`
	updated := request(http.MethodPatch, input)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"match_value": "192.168.4.0/24"`) {
		t.Fatalf("PATCH client groups = %d %s", updated.Code, updated.Body.String())
	}
	if len(applied) != 1 || applied[0].Name != "office" || applied[0].Primary.Endpoint != "tls://1.1.1.1:853" {
		t.Fatalf("applied client-group rules = %+v", applied)
	}
	read := request(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"name": "office"`) {
		t.Fatalf("GET client groups = %d %s", read.Code, read.Body.String())
	}
	invalid := request(http.MethodPatch, `{"groups":[{"name":"bad","match_type":"subnet","match_value":"192.168.4.1/24","primary":{"profile":"cloudflare-standard","transport":"udp"},"secondary":{"profile":"google","transport":"udp"}}]}`)
	if invalid.Code != http.StatusUnprocessableEntity || len(applied) != 1 || applied[0].Name != "office" {
		t.Fatalf("invalid PATCH client groups = %d %s; active groups=%+v", invalid.Code, invalid.Body.String(), applied)
	}
	unknown := request(http.MethodPatch, `{"groups":[],"unknown":true}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown client-group field = %d %s", unknown.Code, unknown.Body.String())
	}
}
