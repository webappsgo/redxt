package database

import (
	"context"
	"testing"
)

func TestReplaceAndListDNSClientGroupForwardersPreservesUnrelatedGroups(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO client_groups (name, match_type, match_value) VALUES ('filter-only', 'subnet', '10.0.0.0/8')`); err != nil {
		t.Fatalf("insert unrelated client group: %v", err)
	}
	want := []DNSClientGroupForwarder{{Name: "office", MatchType: "subnet", MatchValue: "192.168.4.0/24", Enabled: true,
		Primary:   DNSForwarderChoice{Profile: "cloudflare-standard", Transport: "tls"},
		Secondary: DNSForwarderChoice{Profile: "custom", Transport: "https", Endpoint: "https://resolver.example/dns-query"}}}
	if err := ReplaceDNSClientGroupForwarders(ctx, db, want); err != nil {
		t.Fatalf("ReplaceDNSClientGroupForwarders: %v", err)
	}
	loaded, err := ListDNSClientGroupForwarders(ctx, db)
	if err != nil || len(loaded) != 1 || loaded[0].Name != want[0].Name || loaded[0].MatchType != want[0].MatchType ||
		loaded[0].MatchValue != want[0].MatchValue || loaded[0].Enabled != want[0].Enabled ||
		loaded[0].Primary != want[0].Primary || loaded[0].Secondary != want[0].Secondary {
		t.Fatalf("loaded client-group forwarders = %+v, error %v; want %+v", loaded, err, want)
	}
	if err := ReplaceDNSClientGroupForwarders(ctx, db, nil); err != nil {
		t.Fatalf("clear client-group forwarders: %v", err)
	}
	loaded, err = ListDNSClientGroupForwarders(ctx, db)
	if err != nil || len(loaded) != 0 {
		t.Fatalf("client-group forwarders after clear = %+v, error %v", loaded, err)
	}
	var unrelated int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM client_groups WHERE name='filter-only'`).Scan(&unrelated); err != nil || unrelated != 1 {
		t.Fatalf("unrelated client groups retained = %d, error %v; want 1", unrelated, err)
	}
}

func TestReplaceDNSClientGroupForwardersUpdatesExistingGroup(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO client_groups (name, match_type, match_value, blocklist_ids, schedule) VALUES ('office', 'ip', '192.0.2.1', '[3,7]', 'weekday')`); err != nil {
		t.Fatalf("insert existing group: %v", err)
	}
	group := DNSClientGroupForwarder{Name: "office", MatchType: "subnet", MatchValue: "192.0.2.0/24", Enabled: true,
		Primary:   DNSForwarderChoice{Profile: "cloudflare-standard", Transport: "udp"},
		Secondary: DNSForwarderChoice{Profile: "google", Transport: "udp"}}
	if err := ReplaceDNSClientGroupForwarders(ctx, db, []DNSClientGroupForwarder{group}); err != nil {
		t.Fatalf("ReplaceDNSClientGroupForwarders: %v", err)
	}
	var matchValue, blocklists, schedule string
	if err := db.QueryRowContext(ctx, `SELECT match_value, blocklist_ids, schedule FROM client_groups WHERE name='office'`).Scan(&matchValue, &blocklists, &schedule); err != nil ||
		matchValue != group.MatchValue || blocklists != "[3,7]" || schedule != "weekday" {
		t.Fatalf("updated group = (%q, %q, %q), error %v; policies should be preserved", matchValue, blocklists, schedule, err)
	}
}

func TestReplaceDNSForwardingConfigurationIsAtomic(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	rule := DNSConditionalForwarder{MatchType: "domain", MatchValue: "old.example.", Enabled: true,
		Primary:   DNSForwarderChoice{Profile: "cloudflare-standard", Transport: "udp"},
		Secondary: DNSForwarderChoice{Profile: "google", Transport: "udp"}}
	group := DNSClientGroupForwarder{Name: "existing", MatchType: "ip", MatchValue: "192.0.2.1", Enabled: true,
		Primary: rule.Primary, Secondary: rule.Secondary}
	if err := ReplaceDNSForwardingConfiguration(ctx, db, []DNSConditionalForwarder{rule}, []DNSClientGroupForwarder{group}); err != nil {
		t.Fatalf("initial forwarding configuration: %v", err)
	}
	newRule := rule
	newRule.MatchValue = "new.example."
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER reject_test_group BEFORE INSERT ON client_groups WHEN NEW.name = 'force-fail' BEGIN SELECT RAISE(ABORT, 'forced test failure'); END`); err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}
	forcedFailure := group
	forcedFailure.Name = "force-fail"
	if err := ReplaceDNSForwardingConfiguration(ctx, db, []DNSConditionalForwarder{newRule}, []DNSClientGroupForwarder{forcedFailure}); err == nil {
		t.Fatal("ReplaceDNSForwardingConfiguration succeeded despite the injected group insert failure")
	}
	rules, err := ListDNSConditionalForwarders(ctx, db)
	if err != nil || len(rules) != 1 || rules[0].MatchValue != rule.MatchValue {
		t.Fatalf("conditional rules after rollback = %+v, error %v; want old rule %q", rules, err, rule.MatchValue)
	}
}
