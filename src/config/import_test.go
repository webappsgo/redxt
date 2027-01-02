package config

import (
	"os"
	"strings"
	"testing"
)

func TestUndeclaredArchiveImportSettingsAreIgnored(t *testing.T) {
	p := testPaths(t)
	original := []byte("# keep this comment\nserver:\n  port: 6444\n  import:\n    max_archive_size: 1G\n")
	if err := os.WriteFile(p.ConfigFile, original, 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Warnings()) != 0 {
		t.Fatalf("unknown key removal produced warnings = %v", cfg.Warnings())
	}
	backup, err := os.ReadFile(p.ConfigFile + ".bak")
	if err != nil {
		t.Fatalf("read original backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("backup = %q, want original bytes %q", backup, original)
	}
	cleaned, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read cleaned server.yml: %v", err)
	}
	if string(cleaned) == string(original) || !strings.Contains(string(cleaned), "# keep this comment") || strings.Contains(string(cleaned), "import:") {
		t.Fatalf("unknown key was not removed while preserving comments:\n%s", cleaned)
	}
	info, err := os.Stat(p.ConfigFile + ".bak")
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %v, err = %v; want 0600", info, err)
	}
}
