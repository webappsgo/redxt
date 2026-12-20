package config

import (
	"os"
	"strings"
	"testing"
)

func TestUndeclaredArchiveImportSettingsAreIgnored(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  import:\n    max_archive_size: 1G\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	warnings := cfg.Warnings()
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "unknown key") || !strings.Contains(strings.Join(warnings, "\n"), "server.import") {
		t.Fatalf("undeclared archive import setting warnings = %v", warnings)
	}
}
