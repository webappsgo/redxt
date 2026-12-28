package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/security"
)

func TestDNSConditionalForwardersAPIReplacesValidRulesAndAppliesThem(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	var applied []dns.ConditionalForwardRule
	h.dnsConditionalForwardRulesChanged = func(rules []dns.ConditionalForwardRule) {
		applied = append([]dns.ConditionalForwardRule(nil), rules...)
	}
	api := jsonAPIForTest(h)
	endpoint := h.config.APIBasePath() + h.config.AdminBasePath() + "/dns/conditional-forwards"
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, endpoint, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	input := `{"rules":[{"match_type":"domain","match_value":"Example.NET","primary":{"profile":"cloudflare-standard","transport":"tls"},"secondary":{"profile":"google","transport":"https"}}]}`
	updated := request(http.MethodPatch, input)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"match_value": "example.net."`) {
		t.Fatalf("PATCH conditional forwarders = %d %s", updated.Code, updated.Body.String())
	}
	if len(applied) != 1 || applied[0].MatchValue != "example.net." || applied[0].Primary.Endpoint != "tls://1.1.1.1:853" {
		t.Fatalf("applied conditional rules = %+v", applied)
	}
	read := request(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"profile": "cloudflare-standard"`) {
		t.Fatalf("GET conditional forwarders = %d %s", read.Code, read.Body.String())
	}
	invalid := request(http.MethodPatch, `{"rules":[{"match_type":"subnet","match_value":"192.168.4.1/24","primary":{"profile":"cloudflare-standard","transport":"udp"},"secondary":{"profile":"google","transport":"udp"}}]}`)
	if invalid.Code != http.StatusUnprocessableEntity || len(applied) != 1 || applied[0].MatchValue != "example.net." {
		t.Fatalf("invalid PATCH conditional forwarders = %d %s; active rules=%+v", invalid.Code, invalid.Body.String(), applied)
	}
	unknown := request(http.MethodPatch, `{"rules":[],"unknown":true}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown conditional forwarder field = %d %s", unknown.Code, unknown.Body.String())
	}
}
