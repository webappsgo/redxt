package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveDropInDirectoryRenamesLegacyDirectory(t *testing.T) {
	configDir := t.TempDir()
	legacyDir := filepath.Join(configDir, "yaml.d")
	if err := os.Mkdir(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	contents := []byte("server:\n  logs:\n    level: debug\n")
	if err := os.WriteFile(filepath.Join(legacyDir, "10-logs.yml"), contents, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := resolveDropInDirectory(DefaultConfig(), configDir)
	if err != nil {
		t.Fatal(err)
	}
	if got != filepath.Join(configDir, "server.d") {
		t.Fatalf("directory = %q, want server.d", got)
	}
	if _, err := os.Stat(legacyDir); !os.IsNotExist(err) {
		t.Fatalf("legacy directory remains after rename: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(got, "10-logs.yml")); err != nil || string(data) != string(contents) {
		t.Fatalf("renamed drop-in = %q, %v; want unchanged contents", data, err)
	}
}

func TestResolveDropInDirectoryPrefersServerDirectory(t *testing.T) {
	configDir := t.TempDir()
	serverDir := filepath.Join(configDir, "server.d")
	legacyDir := filepath.Join(configDir, "yaml.d")
	for _, dir := range []string{serverDir, legacyDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	got, err := resolveDropInDirectory(cfg, configDir)
	if err != nil {
		t.Fatal(err)
	}
	if got != serverDir {
		t.Fatalf("directory = %q, want %q", got, serverDir)
	}
	if len(cfg.warnings) != 1 {
		t.Fatalf("warnings = %v, want one warning for ignored yaml.d", cfg.warnings)
	}
	if _, err := os.Stat(legacyDir); err != nil {
		t.Fatalf("legacy directory should be left untouched: %v", err)
	}
}

func TestClusterDropInLoadsAfterOperatorDropIns(t *testing.T) {
	configDir := t.TempDir()
	dir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"10-before.yml": "server:\n  logs:\n    level: error\n",
		"cluster.yml":   "server:\n  logs:\n    level: debug\n",
		"99-after.yml":  "server:\n  logs:\n    level: warn\n",
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	loadAreaDropIns(cfg, configDir)
	if cfg.Server.Logs.Level != "debug" {
		t.Fatalf("logs.level = %q, want cluster.yml value debug", cfg.Server.Logs.Level)
	}
}
