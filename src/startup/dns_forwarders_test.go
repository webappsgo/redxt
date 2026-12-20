package startup

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

func TestConfiguredDNSForwardersResolveCatalogEndpoints(t *testing.T) {
	forwarders, err := configuredDNSForwarders(config.DNSForwarderPair{
		Primary:   config.DNSForwarder{Profile: "cloudflare-standard", Transport: "udp"},
		Secondary: config.DNSForwarder{Profile: "google", Transport: "https"},
	})
	if err != nil {
		t.Fatalf("configuredDNSForwarders() error = %v", err)
	}
	if len(forwarders) != 2 || forwarders[0].Endpoint != "udp://1.1.1.1:53" || forwarders[0].Transport != "udp" ||
		forwarders[1].Endpoint != "https://dns.google/dns-query" || forwarders[1].Transport != "https" {
		t.Fatalf("configured DNS forwarders = %+v", forwarders)
	}
}

func TestConfiguredDNSNegativeTrustAnchors(t *testing.T) {
	createdAt := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	values, err := configuredDNSNegativeTrustAnchors([]config.DNSNegativeTrustAnchor{{Zone: "broken.example.",
		Reason: "confirmed DNSSEC signing misconfiguration", CreatedAt: createdAt.Format(time.RFC3339),
		ExpiresAt: createdAt.Add(24 * time.Hour).Format(time.RFC3339)}})
	if err != nil || len(values) != 1 || values[0].Zone != "broken.example." || !values[0].ExpiresAt.Equal(createdAt.Add(24*time.Hour)) {
		t.Fatalf("configuredDNSNegativeTrustAnchors() = %+v, %v", values, err)
	}
	if _, err := configuredDNSNegativeTrustAnchors([]config.DNSNegativeTrustAnchor{{Zone: "broken.example.", CreatedAt: "invalid"}}); err == nil {
		t.Fatal("configuredDNSNegativeTrustAnchors() accepted an invalid timestamp")
	}
}

func TestConfiguredDNSForwardersRejectInvalidEndpoint(t *testing.T) {
	if _, err := configuredDNSForwarders(config.DNSForwarderPair{
		Primary:   config.DNSForwarder{Profile: "unknown", Transport: "udp"},
		Secondary: config.DNSForwarder{Profile: "google", Transport: "udp"},
	}); err == nil {
		t.Fatal("configuredDNSForwarders() accepted an unknown profile")
	}
}

func TestConfiguredConditionalDNSForwardersLoadEnabledRules(t *testing.T) {
	ctx := context.Background()
	serverDB, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = serverDB.Close() }()
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if err := database.ReplaceDNSConditionalForwarders(ctx, serverDB, []database.DNSConditionalForwarder{
		{MatchType: "domain", MatchValue: "example.internal.", Enabled: true,
			Primary:   database.DNSForwarderChoice{Profile: "cloudflare-standard", Transport: "tls"},
			Secondary: database.DNSForwarderChoice{Profile: "custom", Transport: "https", Endpoint: "https://resolver.example/dns-query"}},
		{MatchType: "tld", MatchValue: "off.", Enabled: false,
			Primary:   database.DNSForwarderChoice{Profile: "cloudflare-standard", Transport: "udp"},
			Secondary: database.DNSForwarderChoice{Profile: "google", Transport: "udp"}},
	}); err != nil {
		t.Fatalf("ReplaceDNSConditionalForwarders: %v", err)
	}
	rules, err := configuredConditionalDNSForwarders(ctx, serverDB)
	if err != nil {
		t.Fatalf("configuredConditionalDNSForwarders: %v", err)
	}
	if len(rules) != 1 || rules[0].MatchType != "domain" || rules[0].MatchValue != "example.internal." ||
		rules[0].Primary.Endpoint != "tls://1.1.1.1:853" || rules[0].Secondary.Endpoint != "https://resolver.example/dns-query" {
		t.Fatalf("configured conditional rules = %+v", rules)
	}
}

func TestConfiguredDNSClientGroupForwardersLoadEnabledGroups(t *testing.T) {
	ctx := context.Background()
	serverDB, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = serverDB.Close() }()
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if err := database.ReplaceDNSClientGroupForwarders(ctx, serverDB, []database.DNSClientGroupForwarder{
		{Name: "office", MatchType: "subnet", MatchValue: "192.168.4.0/24", Enabled: true,
			Primary:   database.DNSForwarderChoice{Profile: "cloudflare-standard", Transport: "tls"},
			Secondary: database.DNSForwarderChoice{Profile: "google", Transport: "https"}},
		{Name: "disabled", MatchType: "ip", MatchValue: "192.168.4.99", Enabled: false,
			Primary:   database.DNSForwarderChoice{Profile: "cloudflare-standard", Transport: "udp"},
			Secondary: database.DNSForwarderChoice{Profile: "google", Transport: "udp"}},
	}); err != nil {
		t.Fatalf("ReplaceDNSClientGroupForwarders: %v", err)
	}
	rules, err := configuredDNSClientGroupForwarders(ctx, serverDB)
	if err != nil {
		t.Fatalf("configuredDNSClientGroupForwarders: %v", err)
	}
	if len(rules) != 1 || rules[0].Name != "office" || rules[0].MatchValue != "192.168.4.0/24" ||
		rules[0].Primary.Endpoint != "tls://1.1.1.1:853" || rules[0].Secondary.Endpoint != "https://dns.google/dns-query" {
		t.Fatalf("configured client-group forward rules = %+v", rules)
	}
}
