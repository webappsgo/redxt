package dns

import (
	"errors"
	"net/netip"
	"testing"
)

func TestValidateConditionalForwardRulesCanonicalizesAndOrders(t *testing.T) {
	rules, err := ValidateConditionalForwardRules([]ConditionalForwardRule{
		conditionalTestRule("regex", `^.*\.example\.net\.$`),
		conditionalTestRule("domain", "example.net"),
		conditionalTestRule("subnet", "192.168.0.0/16"),
		conditionalTestRule("subnet", "192.168.4.0/24"),
		conditionalTestRule("tld", ".NET"),
	})
	if err != nil {
		t.Fatalf("ValidateConditionalForwardRules() error = %v", err)
	}
	wantTypes := []string{"subnet", "subnet", "domain", "tld", "regex"}
	wantValues := []string{"192.168.4.0/24", "192.168.0.0/16", "example.net.", "net.", `^.*\.example\.net\.$`}
	for index, rule := range rules {
		if rule.MatchType != wantTypes[index] || rule.MatchValue != wantValues[index] {
			t.Fatalf("ordered rule[%d] = (%q, %q), want (%q, %q)", index, rule.MatchType, rule.MatchValue, wantTypes[index], wantValues[index])
		}
	}
}

func TestConditionalForwardRuleMatches(t *testing.T) {
	tests := []struct {
		name      string
		rule      ConditionalForwardRule
		client    string
		question  string
		wantMatch bool
	}{
		{name: "subnet matches mapped client", rule: conditionalTestRule("subnet", "192.168.4.0/24"), client: "::ffff:192.168.4.8", question: "host.example.", wantMatch: true},
		{name: "subnet rejects other network", rule: conditionalTestRule("subnet", "192.168.4.0/24"), client: "192.168.5.8", question: "host.example.", wantMatch: false},
		{name: "domain includes subdomain", rule: conditionalTestRule("domain", "Example.NET."), client: "192.0.2.4", question: "WWW.example.net.", wantMatch: true},
		{name: "domain excludes adjacent suffix", rule: conditionalTestRule("domain", "example.net"), client: "192.0.2.4", question: "notexample.net.", wantMatch: false},
		{name: "tld matches suffix", rule: conditionalTestRule("tld", "net"), client: "192.0.2.4", question: "host.example.net.", wantMatch: true},
		{name: "tld matches bare label", rule: conditionalTestRule("tld", "net"), client: "192.0.2.4", question: "net.", wantMatch: true},
		{name: "regex matches canonical name", rule: conditionalTestRule("regex", `^host\.example\.org\.$`), client: "192.0.2.4", question: "HOST.example.org", wantMatch: true},
		{name: "regex rejects nonmatch", rule: conditionalTestRule("regex", `^host\.example\.org\.$`), client: "192.0.2.4", question: "other.example.org", wantMatch: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := netip.MustParseAddr(test.client)
			if got := test.rule.Matches(client, test.question); got != test.wantMatch {
				t.Fatalf("Matches(%s, %q) = %v, want %v", client, test.question, got, test.wantMatch)
			}
		})
	}
}

func TestSelectConditionalForwardRuleUsesMostSpecificMatch(t *testing.T) {
	rules, err := ValidateConditionalForwardRules([]ConditionalForwardRule{
		conditionalTestRule("subnet", "192.168.0.0/16"),
		conditionalTestRule("subnet", "192.168.4.0/24"),
		conditionalTestRule("domain", "example.net"),
	})
	if err != nil {
		t.Fatalf("ValidateConditionalForwardRules() error = %v", err)
	}
	rule, ok := SelectConditionalForwardRule(rules, netip.MustParseAddr("192.168.4.10"), "host.example.net.")
	if !ok || rule.MatchValue != "192.168.4.0/24" {
		t.Fatalf("selected rule = (%+v, %v), want /24 subnet rule", rule, ok)
	}
	if _, ok := SelectConditionalForwardRule(rules, netip.MustParseAddr("203.0.113.8"), "unmatched.example.org."); ok {
		t.Fatal("selected a rule for an unmatched query")
	}
}

func TestValidateAndSelectClientGroupForwardRules(t *testing.T) {
	rules, err := ValidateClientGroupForwardRules([]ClientGroupForwardRule{
		{Name: "wide", MatchType: "subnet", MatchValue: "192.168.0.0/16", Enabled: true,
			Primary: conditionalTestRule("domain", "x.test").Primary, Secondary: conditionalTestRule("domain", "x.test").Secondary},
		{Name: "exact", MatchType: "ip", MatchValue: "192.168.4.8", Enabled: true,
			Primary: conditionalTestRule("domain", "y.test").Primary, Secondary: conditionalTestRule("domain", "y.test").Secondary},
		{Name: "narrow", MatchType: "subnet", MatchValue: "192.168.4.0/24", Enabled: true,
			Primary: conditionalTestRule("domain", "z.test").Primary, Secondary: conditionalTestRule("domain", "z.test").Secondary},
	})
	if err != nil {
		t.Fatalf("ValidateClientGroupForwardRules() error = %v", err)
	}
	for _, test := range []struct {
		address string
		name    string
	}{
		{address: "192.168.4.8", name: "exact"},
		{address: "::ffff:192.168.4.9", name: "narrow"},
		{address: "192.168.5.9", name: "wide"},
	} {
		rule, ok := SelectClientGroupForwardRule(rules, netip.MustParseAddr(test.address))
		if !ok || rule.Name != test.name {
			t.Errorf("SelectClientGroupForwardRule(%q) = (%q, %v), want %q", test.address, rule.Name, ok, test.name)
		}
	}
	if _, ok := SelectClientGroupForwardRule(rules, netip.MustParseAddr("203.0.113.4")); ok {
		t.Fatal("selected a client group for an unmatched address")
	}
}

func TestValidateClientGroupForwardRulesRejectsAmbiguousIdentities(t *testing.T) {
	pair := conditionalTestRule("domain", "x.test")
	base := ClientGroupForwardRule{Name: "home", MatchType: "subnet", MatchValue: "192.168.0.0/16", Enabled: true,
		Primary: pair.Primary, Secondary: pair.Secondary}
	for _, rules := range [][]ClientGroupForwardRule{
		{base, {Name: "Home", MatchType: "ip", MatchValue: "192.168.1.1", Enabled: true, Primary: pair.Primary, Secondary: pair.Secondary}},
		{base, {Name: "other", MatchType: "subnet", MatchValue: "192.168.0.1/16", Enabled: true, Primary: pair.Primary, Secondary: pair.Secondary}},
		{{Name: "credential", MatchType: "credential", MatchValue: "bad credential id", Enabled: true, Primary: pair.Primary, Secondary: pair.Secondary}},
	} {
		if _, err := ValidateClientGroupForwardRules(rules); !errors.Is(err, ErrInvalidClientGroupForwardRule) {
			t.Errorf("ValidateClientGroupForwardRules(%+v) error = %v, want invalid group rule", rules, err)
		}
	}
}

func TestClientGroupForwarderPrecedesConditionalAndDefaultPairs(t *testing.T) {
	conditional := conditionalTestRule("domain", "example.test")
	conditional.MatchValue = "example.test."
	clientGroup := ClientGroupForwardRule{Name: "office", MatchType: "subnet", MatchValue: "192.168.4.0/24", Enabled: true,
		Primary:   UpstreamForwarder{Endpoint: "udp://192.0.2.10:53", Transport: "udp"},
		Secondary: UpstreamForwarder{Endpoint: "udp://192.0.2.11:53", Transport: "udp"}}
	r := &IterativeResolver{forwarders: []UpstreamForwarder{
		{Endpoint: "udp://192.0.2.1:53", Transport: "udp"},
		{Endpoint: "udp://192.0.2.2:53", Transport: "udp"},
	}}
	if err := r.SetConditionalForwardRules([]ConditionalForwardRule{conditional}); err != nil {
		t.Fatalf("SetConditionalForwardRules: %v", err)
	}
	if err := r.SetClientGroupForwardRules([]ClientGroupForwardRule{clientGroup}); err != nil {
		t.Fatalf("SetClientGroupForwardRules: %v", err)
	}
	client := netip.MustParseAddr("192.168.4.8")
	question := "host.example.test."
	pair, healthKey, selected := r.selectForwarderPair(client, question)
	if !selected || healthKey != clientGroupForwarderHealthKey(clientGroup) || pair[0].Endpoint != clientGroup.Primary.Endpoint {
		t.Fatalf("selected pair = (%+v, %q, %v), want client-group pair with isolated health", pair, healthKey, selected)
	}
	if err := r.SetClientGroupForwardRules(nil); err != nil {
		t.Fatalf("clear client groups: %v", err)
	}
	pair, healthKey, selected = r.selectForwarderPair(client, question)
	if !selected || healthKey != conditionalForwarderHealthKey(conditional) || pair[0].Endpoint != conditional.Primary.Endpoint {
		t.Fatalf("selected pair = (%+v, %q, %v), want conditional pair with isolated health", pair, healthKey, selected)
	}
	pair, healthKey, selected = r.selectForwarderPair(client, "other.test.")
	if !selected || healthKey != "default" || pair[0].Endpoint != r.forwarders[0].Endpoint {
		t.Fatalf("selected pair = (%+v, %q, %v), want default pair with default health tracking", pair, healthKey, selected)
	}
}

func TestValidateConditionalForwardRulesRejectsInvalidAndDuplicateRules(t *testing.T) {
	tests := []struct {
		name  string
		rules []ConditionalForwardRule
	}{
		{name: "invalid CIDR", rules: []ConditionalForwardRule{conditionalTestRule("subnet", "192.168.4.1/24")}},
		{name: "invalid domain", rules: []ConditionalForwardRule{conditionalTestRule("domain", "bad..example")}},
		{name: "multi-label TLD", rules: []ConditionalForwardRule{conditionalTestRule("tld", "co.uk")}},
		{name: "invalid regex", rules: []ConditionalForwardRule{conditionalTestRule("regex", "[")}},
		{name: "duplicate normalized rule", rules: []ConditionalForwardRule{conditionalTestRule("domain", "Example.net"), conditionalTestRule("domain", "example.net.")}},
		{name: "missing secondary", rules: []ConditionalForwardRule{{MatchType: "domain", MatchValue: "example.net", Primary: UpstreamForwarder{Endpoint: "udp://192.0.2.1:53", Transport: "udp"}}}},
		{name: "same upstream pair", rules: []ConditionalForwardRule{{MatchType: "domain", MatchValue: "example.net", Primary: UpstreamForwarder{Endpoint: "udp://192.0.2.1:53", Transport: "udp"}, Secondary: UpstreamForwarder{Endpoint: "udp://192.0.2.1:53", Transport: "udp"}}}},
		{name: "invalid upstream transport", rules: []ConditionalForwardRule{{MatchType: "domain", MatchValue: "example.net", Primary: UpstreamForwarder{Endpoint: "udp://192.0.2.1:53", Transport: "udp"}, Secondary: UpstreamForwarder{Endpoint: "tcp://192.0.2.2:53", Transport: "invalid"}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ValidateConditionalForwardRules(test.rules); !errors.Is(err, ErrInvalidConditionalForwardRule) {
				t.Fatalf("ValidateConditionalForwardRules() error = %v, want ErrInvalidConditionalForwardRule", err)
			}
		})
	}
}

func conditionalTestRule(matchType, matchValue string) ConditionalForwardRule {
	return ConditionalForwardRule{MatchType: matchType, MatchValue: matchValue, Enabled: true,
		Primary:   UpstreamForwarder{Endpoint: "udp://192.0.2.1:53", Transport: "udp"},
		Secondary: UpstreamForwarder{Endpoint: "udp://192.0.2.2:53", Transport: "udp"}}
}
