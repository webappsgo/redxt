package database

import (
	"context"
	"strings"
	"testing"
)

func TestDNSClientCredentialLookupAndRevocation(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	dohDigest := strings.Repeat("a", 64)
	dotFingerprint := strings.Repeat("b", 64)
	item := DNSClientCredential{ID: "dns_client_a", Name: "router", DoHTokenSHA256: dohDigest, DoTCertificateSHA256: dotFingerprint, Enabled: true}
	if err := SaveDNSClientCredential(ctx, db, item); err != nil {
		t.Fatalf("SaveDNSClientCredential: %v", err)
	}
	if id, ok, err := FindDNSClientCredentialByDoHTokenHash(ctx, db, dohDigest); err != nil || !ok || id != item.ID {
		t.Fatalf("DoH credential lookup = (%q, %t, %v)", id, ok, err)
	}
	if id, ok, err := FindDNSClientCredentialByDoTCertificate(ctx, db, dotFingerprint); err != nil || !ok || id != item.ID {
		t.Fatalf("DoT credential lookup = (%q, %t, %v)", id, ok, err)
	}
	group := DNSClientGroupForwarder{Name: "router", MatchType: "credential", MatchValue: item.ID,
		Primary:   DNSForwarderChoice{Profile: "cloudflare-standard", Transport: "tls"},
		Secondary: DNSForwarderChoice{Profile: "google", Transport: "tls"}}
	if err := ReplaceDNSClientGroupForwarders(ctx, db, []DNSClientGroupForwarder{group}); err != nil {
		t.Fatalf("ReplaceDNSClientGroupForwarders: %v", err)
	}
	if err := DeleteDNSClientCredential(ctx, db, item.ID); err != nil {
		t.Fatalf("DeleteDNSClientCredential: %v", err)
	}
	if _, ok, err := FindDNSClientCredentialByDoHTokenHash(ctx, db, dohDigest); err != nil || ok {
		t.Fatalf("revoked DoH credential lookup = (%t, %v), want absent", ok, err)
	}
	var references int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM client_groups WHERE match_type = 'credential' AND forwarder_pair <> ''`).Scan(&references); err != nil || references != 0 {
		t.Fatalf("remaining revoked credential forwarding references = %d, %v", references, err)
	}
}

func TestDNSClientCredentialAbsentTransportUsesNull(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	item := DNSClientCredential{ID: "dns_client_doh", Name: "DoH only", DoHTokenSHA256: strings.Repeat("a", 64), Enabled: true}
	if err := SaveDNSClientCredential(ctx, db, item); err != nil {
		t.Fatalf("SaveDNSClientCredential: %v", err)
	}
	var isNull bool
	if err := db.QueryRowContext(ctx, `SELECT dot_certificate_sha256 IS NULL FROM dns_client_credentials WHERE id = ?`, item.ID).Scan(&isNull); err != nil {
		t.Fatalf("read absent DoT identity: %v", err)
	}
	if !isNull {
		t.Fatal("absent DoT identity was not stored as NULL")
	}
	items, err := ListDNSClientCredentials(ctx, db)
	if err != nil {
		t.Fatalf("ListDNSClientCredentials: %v", err)
	}
	if len(items) != 1 || items[0].DoTCertificateSHA256 != "" {
		t.Fatalf("listed absent DoT identity = %#v, want an empty string", items)
	}
}

func TestDNSClientGroupRequiresEnabledCredential(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	group := DNSClientGroupForwarder{Name: "missing", MatchType: "credential", MatchValue: "dns_missing",
		Primary:   DNSForwarderChoice{Profile: "cloudflare-standard", Transport: "tls"},
		Secondary: DNSForwarderChoice{Profile: "google", Transport: "tls"}}
	if err := ReplaceDNSClientGroupForwarders(ctx, db, []DNSClientGroupForwarder{group}); err == nil {
		t.Fatal("ReplaceDNSClientGroupForwarders accepted a missing credential")
	}
}
