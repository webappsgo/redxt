package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPeekStartupSettingsMergesOnlyStartupAndRawListenerFields(t *testing.T) {
	p := testPaths(t)
	t.Setenv("PORT", "")
	t.Setenv("LISTEN", "")
	t.Setenv("DNS_PORT", "")
	t.Setenv("DOT_PORT", "")
	t.Setenv("DOQ_PORT", "")
	t.Setenv("TFTP_PORT", "")
	t.Setenv("DHCPV4_PORT", "")
	t.Setenv("DHCPV6_PORT", "")
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: \"8090,8443\"\n  address: \"[::1]\"\n  daemonize: true\n  pidfile: false\n  mode: invalid-value\ndns:\n  enabled: true\n  address: 127.0.0.1\n  port: 5353\n  dot:\n    enabled: false\n    port: 8853\ndhcpv4:\n  enabled: true\n  address: 127.0.0.3\n  port: 1067\ndhcpv6:\n  enabled: false\n  address: ::1\n  port: 1547\ntftp:\n  enabled: true\n  address: 127.0.0.2\n  port: 1069\n  access_cidrs: [all]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(p.Config, "yaml.d")
	if err := os.MkdirAll(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-listeners.yml"), []byte("server:\n  port: 8081\ndns:\n  port: 5354\n  doq:\n    enabled: false\ntftp:\n  port: 2069\n"), 0o600); err != nil {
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
	if !settings.TFTP.Enabled || settings.TFTP.Address != "127.0.0.2" || settings.TFTP.Port != 2069 {
		t.Fatalf("TFTP peek = %+v", settings.TFTP)
	}
	if !settings.DHCPv4.Enabled || settings.DHCPv4.Address != "127.0.0.3" || settings.DHCPv4.Port != 1067 {
		t.Fatalf("DHCPv4 peek = %+v", settings.DHCPv4)
	}
	if settings.DHCPv6.Enabled || settings.DHCPv6.Address != "::1" || settings.DHCPv6.Port != 1547 {
		t.Fatalf("DHCPv6 peek = %+v", settings.DHCPv6)
	}
}

func TestPeekAuditPermissionsReadsOnlyMergedAuditFields(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  logs:\n    audit:\n      group: operators\n      filename: audit.jsonl\n    server:\n      filename: changed.log\n  token: ignored\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(p.Config, "yaml.d")
	if err := os.MkdirAll(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-audit.yml"), []byte("server:\n  logs:\n    audit:\n      filename: current.audit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := PeekAuditPermissions(p)
	if got.Group != "operators" || got.Filename != "current.audit" {
		t.Fatalf("audit permission peek = %+v", got)
	}
}

func TestPeekStartupSettingsReadsDNSUpdateFileFromLastDropIn(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        DNSUPDATE_TSIG_FILE: first.key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(p.Config, "server.d")
	if err := os.MkdirAll(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-dns.yml"), []byte("server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        DNSUPDATE_TSIG_FILE: keys/current.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(p, nil, "")
	if settings.DNSUpdateTSIGFile != "keys/current.conf" {
		t.Fatalf("DNSUPDATE_TSIG_FILE = %q", settings.DNSUpdateTSIGFile)
	}
}

func TestPeekStartupSettingsReadsUpdateBranchFromMergedConfig(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("update:\n  branch: beta\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(p.Config, "server.d")
	if err := os.MkdirAll(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-update.yml"), []byte("update:\n  branch: daily\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-invalid-update.yml"), []byte("update:\n  branch: nightly\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(p, nil, "")
	if settings.UpdateBranch != "devel" {
		t.Fatalf("update branch = %q, want devel from the last valid drop-in", settings.UpdateBranch)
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
	t.Setenv("DOT_PORT", "")
	t.Setenv("DOQ_PORT", "")
	t.Setenv("TFTP_PORT", "2070")
	t.Setenv("DHCPV4_PORT", "1067")
	t.Setenv("DHCPV6_PORT", "1547")
	settings := PeekStartupSettings(p, []int{8090, 9443}, "127.0.0.2")
	if settings.HTTPPort != 8090 || settings.HTTPSPort != 9443 || settings.Listen != "127.0.0.2" {
		t.Fatalf("CLI precedence not applied: %+v", settings)
	}
	if settings.DNS.Port != 5354 || settings.DNSPortSource != "environment variable DNS_PORT" {
		t.Fatalf("DNS_PORT override = %d source %q, want 5354 from env", settings.DNS.Port, settings.DNSPortSource)
	}
	if settings.TFTP.Port != 2070 || settings.TFTPPortSource != "environment variable TFTP_PORT" {
		t.Fatalf("TFTP_PORT override = %d source %q, want 2070 from env", settings.TFTP.Port, settings.TFTPPortSource)
	}
	if settings.DHCPv4.Port != 1067 || settings.DHCPv4PortSource != "environment variable DHCPV4_PORT" ||
		settings.DHCPv6.Port != 1547 || settings.DHCPv6PortSource != "environment variable DHCPV6_PORT" {
		t.Fatalf("DHCP port overrides = %d/%q and %d/%q", settings.DHCPv4.Port, settings.DHCPv4PortSource, settings.DHCPv6.Port, settings.DHCPv6PortSource)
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

func TestEveryStartPortOverrideShadowsInvalidFileValue(t *testing.T) {
	p := testPaths(t)
	t.Setenv("PORT", "8092")
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: 0\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	settings := PeekStartupSettings(p, nil, "")
	cfg, err := LoadWithStartupSettings(p, settings)
	if err != nil {
		t.Fatalf("LoadWithStartupSettings: %v", err)
	}
	if cfg.Server.Port != 8092 {
		t.Fatalf("server.port = %d, want PORT override 8092", cfg.Server.Port)
	}
	for _, warning := range cfg.Warnings() {
		if strings.Contains(warning, "server.port") {
			t.Fatalf("shadowed file value produced a warning: %s", warning)
		}
	}
}

func TestEveryStartPortOverrideIsNotPersistedOnFirstRun(t *testing.T) {
	p := testPaths(t)
	t.Setenv("PORT", "8092")
	settings := PeekStartupSettings(p, nil, "")
	cfg, err := LoadWithStartupSettings(p, settings)
	if err != nil {
		t.Fatalf("LoadWithStartupSettings: %v", err)
	}
	if cfg.Server.Port != 8092 {
		t.Fatalf("effective server.port = %d, want PORT override 8092", cfg.Server.Port)
	}
	data, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read generated server.yml: %v", err)
	}
	var persisted struct {
		Server struct {
			Port int `yaml:"port"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode generated server.yml: %v", err)
	}
	if persisted.Server.Port == 8092 || persisted.Server.Port < 1 || persisted.Server.Port > 65535 {
		t.Fatalf("persisted server.port = %d; want a valid generated default distinct from PORT", persisted.Server.Port)
	}
}

func TestEveryStartModeOverrideShadowsInvalidFileValue(t *testing.T) {
	p := testPaths(t)
	t.Setenv("MODE", "development")
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  mode: invalid\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	settings := PeekStartupSettings(p, nil, "")
	settings.Mode = "development"
	settings.ModeSource = "environment variable MODE"
	cfg, err := LoadWithStartupSettings(p, settings)
	if err != nil {
		t.Fatalf("LoadWithStartupSettings: %v", err)
	}
	if cfg.Server.Mode != "development" {
		t.Fatalf("server.mode = %q, want MODE override development", cfg.Server.Mode)
	}
	for _, warning := range cfg.Warnings() {
		if strings.Contains(warning, "server.mode") {
			t.Fatalf("shadowed file value produced a warning: %s", warning)
		}
	}
}

func TestEveryStartOutputOverrideShadowsInvalidFileValue(t *testing.T) {
	p := testPaths(t)
	t.Setenv("REDXT_OUTPUT_COLOR", "true")
	t.Setenv("REDXT_OUTPUT_EMOJI", "")
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  output:\n    color: invalid\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Output.Color != "true" {
		t.Fatalf("server.output.color = %q, want environment override true", cfg.Server.Output.Color)
	}
	for _, warning := range cfg.Warnings() {
		if strings.Contains(warning, "server.output.color") {
			t.Fatalf("shadowed file value produced a warning: %s", warning)
		}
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
