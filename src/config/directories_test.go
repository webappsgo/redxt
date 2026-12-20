package config

import (
	"strings"
	"testing"
)

func TestDirectorySettingsValidateFilesystemPaths(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Data.Dir = "../outside"
	cfg.CachePath.Dir = "/var/cache/redxt"
	cfg.LogPath.Dir = "relative/logs"
	cfg.BackupPath.Dir = "backup\npath"

	if !cfg.Validate() {
		t.Fatal("Validate() = false, want invalid directory settings reset")
	}
	if cfg.Data.Dir != "" || cfg.BackupPath.Dir != "" {
		t.Fatalf("invalid paths were not reset to platform defaults: data=%q backup=%q", cfg.Data.Dir, cfg.BackupPath.Dir)
	}
	if cfg.CachePath.Dir != "/var/cache/redxt" || cfg.LogPath.Dir != "relative/logs" {
		t.Fatalf("valid paths changed during validation: cache=%q log=%q", cfg.CachePath.Dir, cfg.LogPath.Dir)
	}
	warnings := strings.Join(cfg.Warnings(), " ")
	if !strings.Contains(warnings, "data.dir") || !strings.Contains(warnings, "backup.dir") {
		t.Fatalf("invalid directory settings did not produce key-specific warnings: %s", warnings)
	}
}
