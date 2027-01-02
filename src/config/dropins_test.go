package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClusterDropInLoadsAfterOperatorDropIns(t *testing.T) {
	configDir := t.TempDir()
	dir := filepath.Join(configDir, "server.d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"10-before.yml": "logging:\n  level: error\n",
		"cluster.yml":   "logging:\n  level: debug\n",
		"99-after.yml":  "logging:\n  level: warn\n",
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	loadAreaDropIns(cfg, configDir)
	if cfg.Logs.Level != "debug" {
		t.Fatalf("logs.level = %q, want cluster.yml value debug", cfg.Logs.Level)
	}
}
