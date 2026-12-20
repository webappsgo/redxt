package config

import (
	"os"
	"testing"
)

func TestDNSMigrationPrivateTargetOptInDefaultsOffAndLoads(t *testing.T) {
	if DefaultConfig().DNS.Migration.AllowPrivateTargets {
		t.Fatal("private DNS migration targets are enabled by default")
	}
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("dns:\n  migration:\n    allow_private_targets: true\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if !cfg.DNS.Migration.AllowPrivateTargets {
		t.Fatal("explicit private-target opt-in was not loaded")
	}
}
