package startup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	dnsservice "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/paths"
)

func TestDNSSECNegativeTrustAnchorExpiryPersistsAndRemovesRuntimeState(t *testing.T) {
	configDir := t.TempDir()
	configFile := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configFile, []byte("server:\n  application_name: redxt\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := config.Load(paths.Paths{Config: configDir, ConfigFile: configFile})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	now := time.Now().UTC()
	entry := config.DNSNegativeTrustAnchor{Zone: "expired.example.", Reason: "Confirmed DNSSEC signing failure",
		CreatedAt: now.Add(-7*24*time.Hour - time.Second).Format(time.RFC3339), ExpiresAt: now.Add(-time.Second).Format(time.RFC3339)}
	cfg.DNS.Recursion.NegativeTrustAnchors = []config.DNSNegativeTrustAnchor{entry}
	if err := cfg.Save(); err != nil {
		t.Fatalf("save configured NTA: %v", err)
	}
	resolver := dnsservice.NewIterativeResolver(nil)
	createdAt, _ := time.Parse(time.RFC3339, entry.CreatedAt)
	expiresAt, _ := time.Parse(time.RFC3339, entry.ExpiresAt)
	if _, err := resolver.SetNegativeTrustAnchors([]dnsservice.NegativeTrustAnchor{{Zone: entry.Zone, Reason: entry.Reason,
		CreatedAt: createdAt, ExpiresAt: expiresAt}}); err != nil {
		t.Fatalf("set runtime NTA: %v", err)
	}
	server := &Server{Config: cfg, DNSResolver: resolver}
	if err := server.checkDNSSECNegativeTrustAnchors(context.Background()); err != nil {
		t.Fatalf("checkDNSSECNegativeTrustAnchors: %v", err)
	}
	if len(cfg.DNS.Recursion.NegativeTrustAnchors) != 0 || len(resolver.NegativeTrustAnchors()) != 0 {
		t.Fatalf("expired NTA survived: config=%+v runtime=%+v", cfg.DNS.Recursion.NegativeTrustAnchors, resolver.NegativeTrustAnchors())
	}
	saved, err := config.Load(paths.Paths{Config: configDir, ConfigFile: configFile})
	if err != nil {
		t.Fatalf("reload server.yml: %v", err)
	}
	if len(saved.DNS.Recursion.NegativeTrustAnchors) != 0 {
		t.Fatalf("expired NTA remained in saved server.yml: %+v", saved.DNS.Recursion.NegativeTrustAnchors)
	}
}
