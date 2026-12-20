package config

import (
	"os"
	"testing"
	"time"
)

func TestValidateDNSNegativeTrustAnchors(t *testing.T) {
	now := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)
	valid := []DNSNegativeTrustAnchor{{Zone: "Broken.Example", Reason: "Confirmed signing misconfiguration", CreatedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339)}}
	got, err := ValidateDNSNegativeTrustAnchors(valid, now)
	if err != nil || len(got) != 1 || got[0].Zone != "broken.example." {
		t.Fatalf("ValidateDNSNegativeTrustAnchors() = %+v, %v; want canonical active entry", got, err)
	}

	for _, test := range []struct {
		name   string
		values []DNSNegativeTrustAnchor
	}{
		{name: "root zone", values: []DNSNegativeTrustAnchor{{Zone: ".", Reason: "Confirmed signing misconfiguration", CreatedAt: valid[0].CreatedAt, ExpiresAt: valid[0].ExpiresAt}}},
		{name: "wildcard zone", values: []DNSNegativeTrustAnchor{{Zone: "*.broken.example.", Reason: "Confirmed signing misconfiguration", CreatedAt: valid[0].CreatedAt, ExpiresAt: valid[0].ExpiresAt}}},
		{name: "duplicate canonical zone", values: []DNSNegativeTrustAnchor{valid[0], {Zone: "broken.example.", Reason: "Confirmed signing misconfiguration", CreatedAt: valid[0].CreatedAt, ExpiresAt: valid[0].ExpiresAt}}},
		{name: "lifetime over one week", values: []DNSNegativeTrustAnchor{{Zone: "broken.example.", Reason: "Confirmed signing misconfiguration", CreatedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(7*24*time.Hour + time.Second).Format(time.RFC3339)}}},
		{name: "future creation time", values: []DNSNegativeTrustAnchor{{Zone: "broken.example.", Reason: "Confirmed signing misconfiguration", CreatedAt: now.Add(time.Second).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}}},
		{name: "short reason", values: []DNSNegativeTrustAnchor{{Zone: "broken.example.", Reason: "temporary", CreatedAt: valid[0].CreatedAt, ExpiresAt: valid[0].ExpiresAt}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ValidateDNSNegativeTrustAnchors(test.values, now); err == nil {
				t.Fatal("invalid negative trust anchor list was accepted")
			}
		})
	}
}

func TestDNSRecursionLoadsNegativeTrustAnchors(t *testing.T) {
	paths := testPaths(t)
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	expires := created.Add(12 * time.Hour)
	contents := "dns:\n  recursion:\n    negative_trust_anchors:\n      - zone: broken.example.\n        reason: confirmed signing misconfiguration\n        created_at: " + created.Format(time.RFC3339) + "\n        expires_at: " + expires.Format(time.RFC3339) + "\n"
	if err := os.WriteFile(paths.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(paths)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	anchors := cfg.DNS.Recursion.NegativeTrustAnchors
	if len(anchors) != 1 || anchors[0].Zone != "broken.example." {
		t.Fatalf("configured DNS negative trust anchors = %+v", anchors)
	}
}
