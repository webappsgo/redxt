package startup

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
)

func TestLegacyAliasConflictAppearsInHealthDegradedReasons(t *testing.T) {
	configDir := t.TempDir()
	configFile := filepath.Join(configDir, "server.yml")
	contents := "server:\n  ssl:\n    dns01:\n      provider: route53\n    letsencrypt:\n      provider: cloudflare\n"
	if err := os.WriteFile(configFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := config.Load(paths.Paths{Config: configDir, ConfigFile: configFile})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if got := credentialHealthReasons(cfg); !slices.Contains(got, healthConfigConflict) {
		t.Fatalf("health degraded reasons = %v, want %q", got, healthConfigConflict)
	}
}
