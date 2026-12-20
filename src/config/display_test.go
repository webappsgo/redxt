package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/paths"
)

func TestDisplaySettingsReportsLayerAndDefaultSources(t *testing.T) {
	cfg := DefaultConfig()
	cfg.path = "/config/server.yml"
	cfg.sources = map[string]string{
		"server.application_name": cfg.path,
		"server.port":             "/config/server.d/20-listen.yml",
	}
	cfg.Server.ApplicationName = "Configured"
	cfg.Server.Port = 8123
	settings := cfg.DisplaySettings()
	if got, ok := displayValueAtPath(settings, "server.application_name"); !ok || got.Source != "server.yml" || got.Value != "Configured" {
		t.Fatalf("base-file setting = %#v, found %t", got, ok)
	}
	if got, ok := displayValueAtPath(settings, "server.port"); !ok || got.Source != "/config/server.d/20-listen.yml" || got.Value != 8123 {
		t.Fatalf("drop-in setting = %#v, found %t", got, ok)
	}
	if got, ok := displayValueAtPath(settings, "server.mode"); !ok || got.Source != "default" {
		t.Fatalf("default setting = %#v, found %t", got, ok)
	}
}

func TestLoadReadOnlyDoesNotCreateOrRepairConfigurationFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "server.yml")
	contents := []byte("server:\n  application_name: Read only\n")
	if err := os.WriteFile(configPath, contents, 0o644); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(dropInDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "20-name.yml")
	dropInContents := []byte("server:\n  application_name: Drop in\n")
	if err := os.WriteFile(dropInPath, dropInContents, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadReadOnly(paths.Paths{Config: dir, ConfigFile: configPath}, StartupSettings{})
	if err != nil {
		t.Fatalf("LoadReadOnly() error = %v", err)
	}
	if cfg.Server.ApplicationName != "Drop in" {
		t.Fatalf("application name = %q", cfg.Server.ApplicationName)
	}
	got, err := os.ReadFile(configPath)
	if err != nil || string(got) != string(contents) {
		t.Fatalf("read-only load changed server.yml: content = %q, error = %v", got, err)
	}
	info, err := os.Stat(configPath)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("read-only load changed mode: mode = %v, error = %v", info.Mode().Perm(), err)
	}
	dropInGot, err := os.ReadFile(dropInPath)
	if err != nil || string(dropInGot) != string(dropInContents) {
		t.Fatalf("read-only load changed drop-in: content = %q, error = %v", dropInGot, err)
	}
	dropInInfo, err := os.Stat(dropInPath)
	if err != nil || dropInInfo.Mode().Perm() != 0o644 {
		t.Fatalf("read-only load changed drop-in mode: mode = %v, error = %v", dropInInfo.Mode().Perm(), err)
	}
	dropInDirInfo, err := os.Stat(dropInDir)
	if err != nil || dropInDirInfo.Mode().Perm() != 0o755 {
		t.Fatalf("read-only load changed drop-in directory mode: mode = %v, error = %v", dropInDirInfo.Mode().Perm(), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("read-only load created secrets.yml: error = %v", err)
	}
}

func TestDisplaySettingsShowsReadOnlyOverridesAndEnvironmentOnlyValues(t *testing.T) {
	t.Setenv("PORT", "8130")
	t.Setenv("DATABASE_DIR", "/var/lib/redxt/sqlite")
	t.Setenv("NO_COLOR", "1")
	t.Setenv("DEBUG", "true")
	t.Setenv("PID_FILE", "/run/redxt.pid")
	t.Setenv("DISPLAY", ":0")
	cfg := DefaultConfig()
	cfg.sources = map[string]string{
		"server.port":   "command-line flag --port",
		"server.listen": "environment variable LISTEN",
	}
	cfg.Server.Port = 8131
	settings := cfg.DisplaySettings()
	if got, ok := displayValueAtPath(settings, "server.port"); !ok || got.Source != "command-line flag --port" {
		t.Fatalf("flag source = %#v, found %t", got, ok)
	}
	if got, ok := displayValueAtPath(settings, "server.listen"); !ok || got.Source != "environment variable LISTEN" {
		t.Fatalf("environment source = %#v, found %t", got, ok)
	}
	if got, ok := displayValueAtPath(settings, "DATABASE_DIR"); !ok || got.Group != "environment" || got.Source != "environment variable DATABASE_DIR" || got.Value != "/var/lib/redxt/sqlite" {
		t.Fatalf("environment-only value = %#v, found %t", got, ok)
	}
	for _, excluded := range []string{"DEBUG", "PID_FILE", "DISPLAY"} {
		if _, ok := displayValueAtPath(settings, excluded); ok {
			t.Errorf("excluded environment value %q was displayed", excluded)
		}
	}
}

func TestDisplaySettingsMasksNestedProviderSecrets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Auth.OIDC.Providers = []map[string]any{{
		"name": "example", "issuer": "https://id.example.test",
		"client_secret": "raw-oidc-secret",
	}}
	cfg.Server.Auth.LDAP.Providers = []map[string]any{{"name": "directory", "bind_password": "raw-ldap-secret"}}
	cfg.Server.Auth.SAML.Providers = []map[string]any{{"name": "sso", "sp_private_key_pem": "raw-saml-private-key"}}
	settings := cfg.DisplaySettings()
	encoded := fmt.Sprint(settings)
	for _, secret := range []string{"raw-oidc-secret", "raw-ldap-secret", "raw-saml-private-key"} {
		if strings.Contains(encoded, secret) {
			t.Errorf("display output contains a raw provider secret")
		}
	}
	for _, key := range []string{
		"server.auth.oidc.providers", "server.auth.ldap.providers", "server.auth.saml.providers",
	} {
		setting, ok := displayValueAtPath(settings, key)
		if !ok {
			t.Errorf("provider list %q missing", key)
			continue
		}
		if !strings.Contains(fmt.Sprint(setting.Value), maskedDisplayValue) {
			t.Errorf("provider list %q does not show masked secret fields", key)
		}
	}
}
