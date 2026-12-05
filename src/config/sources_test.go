package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveWritesChangedValueToSupplyingDropIn(t *testing.T) {
	p := testPaths(t)
	base := "# base settings\nserver:\n  privacy:\n    retention:\n      period: base value\n"
	if err := os.WriteFile(p.ConfigFile, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(p.Config, "server.d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dir, "20-privacy.yml")
	dropIn := "# operator override\nserver:\n  privacy:\n    retention:\n      period: operator value # keep this comment\n"
	if err := os.WriteFile(dropInPath, []byte(dropIn), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Privacy.Retention.Period != "operator value" {
		t.Fatalf("effective value = %q, want operator value", cfg.Server.Privacy.Retention.Period)
	}
	cfg.Server.Privacy.Retention.Period = "updated value"
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	baseAfter, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(baseAfter) != base {
		t.Fatalf("base config changed despite the drop-in supplying the value:\n%s", baseAfter)
	}
	dropInAfter, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dropInAfter), "period: updated value") || !strings.Contains(string(dropInAfter), "# operator override") || !strings.Contains(string(dropInAfter), "# keep this comment") {
		t.Fatalf("drop-in update lost its value or comments:\n%s", dropInAfter)
	}
}

func TestSaveWritesDefaultBackedValueToServerYMLAndPreservesComments(t *testing.T) {
	p := testPaths(t)
	contents := "# keep this header\nserver:\n  privacy:\n    retention:\n      period: default source\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Privacy.Retention.Period = "changed in panel"
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved), "period: changed in panel") || !strings.Contains(string(saved), "# keep this header") {
		t.Fatalf("server.yml did not preserve the header while saving the changed value:\n%s", saved)
	}
}
