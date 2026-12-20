package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWarningNamesConfigPathUsesPathBoundaries(t *testing.T) {
	tests := []struct {
		warning string
		path    string
		want    bool
	}{
		{warning: "invalid server.tor.bandwidth_rate value", path: "server.tor.bandwidth_rate", want: true},
		{warning: "invalid restore.max_files value", path: "server.backup.restore.max_files", want: true},
		{warning: "invalid server.security.foo_extra value", path: "server.security.foo", want: false},
		{warning: "invalid server.security.foo_suffix value", path: "server.security.foo", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.path+"/"+tt.warning, func(t *testing.T) {
			if got := warningNamesConfigPath(tt.warning, tt.path); got != tt.want {
				t.Fatalf("warningNamesConfigPath(%q, %q) = %t, want %t", tt.warning, tt.path, got, tt.want)
			}
		})
	}
}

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

func TestSourceLabelsGeneratedClusterSettingsAsDatabase(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  branding:\n    title: Local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(p.Config, "server.d")
	if err := os.Mkdir(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clusterFile := filepath.Join(dropInDir, "cluster.yml")
	if err := os.WriteFile(clusterFile, []byte("server:\n  branding:\n    title: Shared\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Source("server.branding.title"); got != "cluster database" {
		t.Fatalf("shared title source = %q, want cluster database", got)
	}
	if got := cfg.sources["server.branding.title"]; got != clusterFile {
		t.Fatalf("internal shared title source = %q, want file path %q", got, clusterFile)
	}
}

func TestSaveRejectsChangesSuppliedByEveryStartEnvironment(t *testing.T) {
	p := testPaths(t)
	t.Setenv("REDXT_OUTPUT_COLOR", "sure")
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  output:\n    color: never\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Source("server.output.color"); got != "environment variable REDXT_OUTPUT_COLOR" {
		t.Fatalf("source = %q, want environment variable REDXT_OUTPUT_COLOR", got)
	}
	before, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Output.Color = "never"
	err = cfg.Save()
	if err == nil || !strings.Contains(err.Error(), "server.output.color is read-only because it is supplied by environment variable REDXT_OUTPUT_COLOR") {
		t.Fatalf("Save error = %v, want source-specific read-only error", err)
	}
	after, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("read-only save changed server.yml:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

func TestValidateConfigChangesWritableNamesCommandLineSource(t *testing.T) {
	cfg := DefaultConfig()
	cfg.snapshot, _ = cloneConfigSnapshot(cfg)
	cfg.SetSource("server.baseurl", "command-line flag --baseurl")
	cfg.Server.BaseURL = "/override"
	err := cfg.validateConfigChangesWritable()
	if err == nil || !strings.Contains(err.Error(), "command-line flag --baseurl") {
		t.Fatalf("validation error = %v, want the command-line source", err)
	}
}

func TestReadOnlySourceUsesEffectiveValueAsSaveBaseline(t *testing.T) {
	cfg := DefaultConfig()
	cfg.snapshot, _ = cloneConfigSnapshot(cfg)
	cfg.Server.Port = 8654
	cfg.SetSource("server.port", "command-line flag --port")
	if err := cfg.validateConfigChangesWritable(); err != nil {
		t.Fatalf("unchanged command-line override blocked an unrelated save: %v", err)
	}
	cfg.Server.Port = 8655
	if err := cfg.validateConfigChangesWritable(); err == nil || !strings.Contains(err.Error(), "command-line flag --port") {
		t.Fatalf("changed command-line override error = %v, want source-specific read-only error", err)
	}
}
