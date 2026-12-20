package dns

import (
	"net/netip"
	"testing"
)

func TestClientGroupCredentialPrecedesIPAndSubnet(t *testing.T) {
	forwarders := func(address string) UpstreamForwarder {
		return UpstreamForwarder{Endpoint: "tls://" + address + ":853", Transport: "tls"}
	}
	rules, err := ValidateClientGroupForwardRules([]ClientGroupForwardRule{
		{Name: "office", MatchType: "subnet", MatchValue: "192.168.4.0/24", Enabled: true, Primary: forwarders("1.1.1.1"), Secondary: forwarders("1.0.0.1")},
		{Name: "router", MatchType: "ip", MatchValue: "192.168.4.10", Enabled: true, Primary: forwarders("8.8.8.8"), Secondary: forwarders("8.8.4.4")},
		{Name: "secure-router", MatchType: "credential", MatchValue: "dns_router_1", Enabled: true, Primary: forwarders("9.9.9.9"), Secondary: forwarders("149.112.112.112")},
	})
	if err != nil {
		t.Fatalf("ValidateClientGroupForwardRules: %v", err)
	}
	rule, ok := SelectClientGroupForwardRuleForIdentity(rules, "dns_router_1", netip.MustParseAddr("192.168.4.10"))
	if !ok || rule.Name != "secure-router" {
		t.Fatalf("credential identity selected (%+v, %t), want secure-router", rule, ok)
	}
	rule, ok = SelectClientGroupForwardRuleForIdentity(rules, "", netip.MustParseAddr("192.168.4.10"))
	if !ok || rule.Name != "router" {
		t.Fatalf("IP identity selected (%+v, %t), want exact IP group", rule, ok)
	}
}
