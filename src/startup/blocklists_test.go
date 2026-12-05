package startup

import (
	"net/netip"
	"testing"

	"github.com/webappsgo/redxt/src/blocklist"
	"github.com/webappsgo/redxt/src/config"
)

func TestConfiguredBlocklistsIncludesFixedBuiltInAndConfiguredSources(t *testing.T) {
	disabled := false
	sources := configuredBlocklists(config.SecurityBlocklists{ExtraSources: []config.SecurityBlocklistSource{
		{ID: "custom_ip", Type: blocklist.TypeIP, URL: "https://example.com/ip", Format: blocklist.FormatCIDR},
		{ID: "custom_domain", Type: blocklist.TypeDomain, URL: "https://example.com/domain", Enabled: &disabled},
	}})
	if len(sources) != 3 {
		t.Fatalf("source count = %d, want builtin plus two configured feeds", len(sources))
	}
	if got := sources[0]; got != blocklist.BuiltinSource() {
		t.Fatalf("built-in source = %#v, want fixed source %#v", got, blocklist.BuiltinSource())
	}
	if sources[1].ID != "custom_ip" || !sources[1].Enabled || sources[1].Format != blocklist.FormatCIDR {
		t.Fatalf("custom IP source = %#v", sources[1])
	}
	if sources[2].ID != "custom_domain" || sources[2].Enabled {
		t.Fatalf("disabled domain source = %#v", sources[2])
	}
}

func TestTrustedProxyPrefixesForBlocklistExclusions(t *testing.T) {
	s := &Server{Config: config.DefaultConfig()}
	s.Config.Server.TrustedProxies.Additional = []string{"203.0.113.8", "198.51.100.0/24", "proxy.example.com"}
	prefixes := s.trustedProxyPrefixes()
	if len(prefixes) != 2 {
		t.Fatalf("trusted prefixes = %#v, want address and CIDR only", prefixes)
	}
	want := []netip.Prefix{netip.MustParsePrefix("203.0.113.8/32"), netip.MustParsePrefix("198.51.100.0/24")}
	for i := range want {
		if prefixes[i] != want[i] {
			t.Fatalf("trusted prefix %d = %s, want %s", i, prefixes[i], want[i])
		}
	}
}
