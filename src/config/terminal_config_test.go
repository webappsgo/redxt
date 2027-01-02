package config

import (
	"os"
	"strings"
	"testing"
)

func TestTerminalConfigUsesCanonicalRootAndDropsNestedOutput(t *testing.T) {
	p := testPaths(t)
	contents := "server:\n  output:\n    color: false\nterminal:\n  color: true\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if cfg.Terminal.Color != "true" || cfg.Server.Output.Color != "true" {
		t.Fatalf("terminal settings = root %q, runtime %q", cfg.Terminal.Color, cfg.Server.Output.Color)
	}
	stored, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if !strings.Contains(string(stored), "terminal:\n") || strings.Contains(string(stored), "output:") {
		t.Fatalf("server.yml did not retain only the canonical terminal section:\n%s", stored)
	}
}
