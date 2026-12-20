package database

import (
	"context"
	"database/sql"
	"testing"
)

func TestReplaceAndListDNSConditionalForwarders(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	first := []DNSConditionalForwarder{{
		MatchType: "domain", MatchValue: "example.internal.", Enabled: true,
		Primary:   DNSForwarderChoice{Profile: "custom", Transport: "tls", Endpoint: "tls://192.0.2.53:853"},
		Secondary: DNSForwarderChoice{Profile: "google", Transport: "https"},
	}}
	if err := ReplaceDNSConditionalForwarders(ctx, db, first); err != nil {
		t.Fatalf("ReplaceDNSConditionalForwarders first: %v", err)
	}
	loaded, err := ListDNSConditionalForwarders(ctx, db)
	if err != nil {
		t.Fatalf("ListDNSConditionalForwarders: %v", err)
	}
	if len(loaded) != 1 || loaded[0].MatchType != first[0].MatchType || loaded[0].MatchValue != first[0].MatchValue || !loaded[0].Enabled ||
		loaded[0].Primary != first[0].Primary || loaded[0].Secondary != first[0].Secondary {
		t.Fatalf("loaded conditional forwarding rules = %+v, want %+v", loaded, first)
	}
	second := []DNSConditionalForwarder{{
		MatchType: "subnet", MatchValue: "192.168.4.0/24", Enabled: false,
		Primary:   DNSForwarderChoice{Profile: "cloudflare-standard", Transport: "udp"},
		Secondary: DNSForwarderChoice{Profile: "custom", Transport: "https", Endpoint: "https://resolver.example/dns-query"},
	}}
	if err := ReplaceDNSConditionalForwarders(ctx, db, second); err != nil {
		t.Fatalf("ReplaceDNSConditionalForwarders second: %v", err)
	}
	loaded, err = ListDNSConditionalForwarders(ctx, db)
	if err != nil || len(loaded) != 1 || loaded[0].MatchType != second[0].MatchType || loaded[0].MatchValue != second[0].MatchValue || loaded[0].Enabled ||
		loaded[0].Primary != second[0].Primary || loaded[0].Secondary != second[0].Secondary {
		t.Fatalf("replaced conditional forwarding rules = %+v, error %v; want %+v", loaded, err, second)
	}
	var forwarderCount int
	if err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error { return row.Scan(&forwarderCount) }, `SELECT COUNT(*) FROM forwarders`); err != nil {
		t.Fatalf("count forwarders: %v", err)
	}
	if forwarderCount != 2 {
		t.Fatalf("stored forwarder rows = %d, want 2 after replacing the prior pair", forwarderCount)
	}
	if err := ReplaceDNSConditionalForwarders(ctx, db, nil); err != nil {
		t.Fatalf("ReplaceDNSConditionalForwarders empty: %v", err)
	}
	loaded, err = ListDNSConditionalForwarders(ctx, db)
	if err != nil || len(loaded) != 0 {
		t.Fatalf("empty forwarding rules = %+v, error %v; want empty", loaded, err)
	}
}
