package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPeekStartupSettingsMergesOnlyStartupAndRawListenerFields(t *testing.T) {
	p := testPaths(t)
	t.Setenv("PORT", "")
	t.Setenv("LISTEN", "")
	t.Setenv("DNS_PORT", "")
	t.Setenv("DOT_PORT", "")
	t.Setenv("DOQ_PORT", "")
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: \"8090,8443\"\n  address: \"[::1]\"\n  daemonize: true\n  pidfile: false\n  mode: invalid-value\ndns:\n  enabled: true\n  address: 127.0.0.1\n  port: 5353\n  dot:\n    enabled: false\n    port: 8853\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(p.Config, "yaml.d")
	if err := os.MkdirAll(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-listeners.yml"), []byte("server:\n  port: 8081\ndns:\n  port: 5354\n  doq:\n    enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-invalid.yml"), []byte("server: [invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(p, nil, "")
	if settings.HTTPPort != 8081 || settings.HTTPSPort != 0 {
		t.Fatalf("ports = %d,%d; want 8081,0", settings.HTTPPort, settings.HTTPSPort)
	}
	if settings.Listen != "::1" || !settings.Daemonize || settings.PIDFile {
		t.Fatalf("server peek = %+v", settings)
	}
	if !settings.DNS.Enabled || settings.DNS.Address != "127.0.0.1" || settings.DNS.Port != 5354 {
		t.Fatalf("DNS peek = %+v", settings.DNS)
	}
	if settings.DNS.DoT.Enabled || settings.DNS.DoT.Port != 8853 || settings.DNS.DoQ.Enabled {
		t.Fatalf("encrypted DNS peek = %+v", settings.DNS)
	}
}

func TestPeekStartupSettingsAppliesEnvironmentThenCLI(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: 8080\n  listen: 127.0.0.1\ndns:\n  port: 5353\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PORT", "8082,8443")
	t.Setenv("LISTEN", "[::1]")
	t.Setenv("DNS_PORT", "5354")
	settings := PeekStartupSettings(p, []int{8090, 9443}, "127.0.0.2")
	if settings.HTTPPort != 8090 || settings.HTTPSPort != 9443 || settings.Listen != "127.0.0.2" {
		t.Fatalf("CLI precedence not applied: %+v", settings)
	}
	if settings.DNS.Port != 5353 {
		t.Fatalf("DNS_PORT changed the listener from its file value: %d", settings.DNS.Port)
	}
}

func TestLoadWithPortFallbackUsesPeekedFirstRunPort(t *testing.T) {
	p := testPaths(t)
	t.Setenv("PORT", "")
	cfg, err := LoadWithPortFallback(p, 64777)
	if err != nil {
		t.Fatalf("LoadWithPortFallback: %v", err)
	}
	if cfg.Server.Port != 64777 {
		t.Fatalf("server.port = %d, want 64777", cfg.Server.Port)
	}
}

func TestApplyInitEnvDoesNotReadEveryStartListenerVariables(t *testing.T) {
	t.Setenv("PORT", "8080,8443")
	t.Setenv("LISTEN", "127.0.0.1")
	cfg := DefaultConfig()
	cfg.applyInitEnv(true)
	if cfg.Server.Port != 0 || cfg.Server.Listen != DefaultConfig().Server.Listen {
		t.Fatalf("init-only environment changed listener settings: %d, %q", cfg.Server.Port, cfg.Server.Listen)
	}
}
