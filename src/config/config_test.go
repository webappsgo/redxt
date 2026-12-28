package config

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/redxt/src/paths"
)

// testPaths returns a paths value rooted in a temporary directory so
// that Load never touches the real system configuration.
func testPaths(t *testing.T) paths.Paths {
	t.Helper()
	dir := t.TempDir()
	return paths.Paths{
		Config:     dir,
		ConfigFile: filepath.Join(dir, "server.yml"),
	}
}

func TestLoadFirstRunWritesDefaults(t *testing.T) {
	p := testPaths(t)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.ApplicationName != DefaultApplicationName {
		t.Fatalf("application_name = %q, want %q", cfg.Server.ApplicationName, DefaultApplicationName)
	}
	if cfg.ConfigPath.Dir != p.Config {
		t.Fatalf("config.dir = %q, want resolved configuration directory %q", cfg.ConfigPath.Dir, p.Config)
	}
	if got := cfg.Server.Notifications.RetentionDays; got != 30 {
		t.Fatalf("notification retention days = %d, want 30", got)
	}
	if got := cfg.Server.Notifications.WebUI.Duration.Duration(); got != 3*time.Second {
		t.Fatalf("toast duration = %s, want 3s", got)
	}
	if got := cfg.Server.Notifications.WebUI.WarningDuration.Duration(); got != 5*time.Second {
		t.Fatalf("toast warning duration = %s, want 5s", got)
	}
	if !cfg.DNS.Enabled || cfg.DNS.Port != 53 {
		t.Fatalf("DNS listener defaults = enabled:%v port:%d, want enabled on 53", cfg.DNS.Enabled, cfg.DNS.Port)
	}
	if !cfg.Server.Tor.Enabled {
		t.Fatal("tor.enabled default = false, want true")
	}
	if cfg.DNS.QueryLogRetentionDays != 30 {
		t.Fatalf("DNS query-log retention = %d days, want 30", cfg.DNS.QueryLogRetentionDays)
	}
	if !cfg.DNS.DoT.Enabled || cfg.DNS.DoT.Port != 853 {
		t.Fatalf("DoT listener defaults = enabled:%v port:%d, want enabled on 853", cfg.DNS.DoT.Enabled, cfg.DNS.DoT.Port)
	}
	if !cfg.DNS.DoQ.Enabled || cfg.DNS.DoQ.Port != 853 {
		t.Fatalf("DoQ listener defaults = enabled:%v port:%d, want enabled on 853", cfg.DNS.DoQ.Enabled, cfg.DNS.DoQ.Port)
	}
	if !cfg.TFTP.Enabled || cfg.TFTP.Port != 69 {
		t.Fatalf("TFTP listener defaults = enabled:%v port:%d, want enabled on 69", cfg.TFTP.Enabled, cfg.TFTP.Port)
	}
	if cfg.DNSAddress() != cfg.Server.Listen {
		t.Fatalf("DNSAddress() = %q, want the server listen address %q", cfg.DNSAddress(), cfg.Server.Listen)
	}
	if cfg.DoTAddress() != cfg.DNSAddress() {
		t.Fatalf("DoTAddress() = %q, want inherited DNS address %q", cfg.DoTAddress(), cfg.DNSAddress())
	}
	if cfg.DoQAddress() != cfg.DNSAddress() {
		t.Fatalf("DoQAddress() = %q, want inherited DNS address %q", cfg.DoQAddress(), cfg.DNSAddress())
	}
	if cfg.TFTPAddress() != cfg.Server.Listen {
		t.Fatalf("TFTPAddress() = %q, want server listen address %q", cfg.TFTPAddress(), cfg.Server.Listen)
	}
	info, err := os.Stat(p.ConfigFile)
	if err != nil {
		t.Fatalf("server.yml was not created: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("server.yml mode = %o, want 600 because it holds secrets", perm)
	}
	contents, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("reading server.yml: %v", err)
	}
	if !strings.Contains(string(contents), "port:") || strings.Contains(string(contents), "config:") || strings.Contains(string(contents), "username_blocklist_extra") || strings.Contains(string(contents), "branding:\n                content: {}") {
		t.Errorf("server.yml must contain seeded values without serializing built-in defaults:\n%s", contents)
	}
	for _, dir := range []string{"yaml.d", "server.d"} {
		if _, err := os.Stat(filepath.Join(p.Config, dir)); !os.IsNotExist(err) {
			t.Fatalf("first run must not create drop-in directory %s: %v", dir, err)
		}
	}
}

func TestCustomDomainSettingsDoNotExposeFeatureToggleOrRenewalWindow(t *testing.T) {
	encoded, err := yaml.Marshal(DefaultConfig().Server.Features.CustomDomains)
	if err != nil {
		t.Fatalf("marshal custom-domain settings: %v", err)
	}
	text := string(encoded)
	if strings.Contains(text, "enabled:") || strings.Contains(text, "ssl_renewal_days:") {
		t.Fatalf("custom-domain settings expose a feature toggle or renewal window:\n%s", text)
	}
	var legacy CustomDomains
	if err = yaml.Unmarshal([]byte("enabled: false\nssl_renewal_days: 7\nmax_domains_per_org: 3\n"), &legacy); err != nil {
		t.Fatalf("load legacy custom-domain settings: %v", err)
	}
	if legacy.MaxDomainsPerOrg != 3 {
		t.Fatalf("legacy settings max_domains_per_org = %d, want 3", legacy.MaxDomainsPerOrg)
	}
}

func TestConfigDirectorySettingIsInformational(t *testing.T) {
	p := testPaths(t)
	const informationalPath = "/operator-note/config"
	if err := os.WriteFile(p.ConfigFile, []byte("config:\n  dir: "+informationalPath+"\nserver:\n  application_name: loaded-from-resolved-file\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Path() != p.ConfigFile || cfg.Server.ApplicationName != "loaded-from-resolved-file" {
		t.Fatalf("config.dir changed file resolution: path=%q application_name=%q", cfg.Path(), cfg.Server.ApplicationName)
	}
	if cfg.ConfigPath.Dir != informationalPath {
		t.Fatalf("informational config.dir = %q, want %q", cfg.ConfigPath.Dir, informationalPath)
	}
	if warnings := strings.Join(cfg.Warnings(), " "); strings.Contains(warnings, "config.dir") {
		t.Fatalf("recognized config.dir produced an unknown-key warning: %s", warnings)
	}
	cfg.Server.ApplicationName = "saved-with-informational-dir"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read saved server.yml: %v", err)
	}
	if !strings.Contains(string(saved), "dir: "+informationalPath) {
		t.Fatalf("saving another setting changed the informational config.dir value:\n%s", saved)
	}
}

func TestNotificationHealthSettingsValidateAndRestoreDefaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Notifications.DatabaseError.Failures = 0
	cfg.Server.Notifications.DatabaseError.Repeat = 0
	cfg.Server.Notifications.DiskLow.ThresholdPercent = 101
	cfg.Server.Notifications.DiskLow.Repeat = 0
	cfg.validateNotifications(DefaultConfig())
	got := cfg.Server.Notifications
	if got.DatabaseError.Failures != 3 || got.DatabaseError.Repeat.Duration() != 24*time.Hour {
		t.Fatalf("database error settings = %+v, want documented defaults", got.DatabaseError)
	}
	if got.DiskLow.ThresholdPercent != 85 || got.DiskLow.Repeat.Duration() != 24*time.Hour {
		t.Fatalf("disk low settings = %+v, want documented defaults", got.DiskLow)
	}
}

func TestSecurityAllowlistNormalizesAndSkipsInvalidEntries(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Security.Allowlist = []AllowlistEntry{
		{CIDR: "10.0.0.5", Description: "  admin host  "},
		{CIDR: "192.0.2.9/24", Description: "office"},
		{CIDR: "192.0.2.0/24", Description: "duplicate"},
		{CIDR: "0.0.0.0/7", Description: "too broad"},
		{CIDR: "not-an-address"},
	}
	cfg.Validate()
	entries := cfg.Server.Security.Allowlist
	if len(entries) != 2 {
		t.Fatalf("allowlist entries = %+v, want two valid normalized entries", entries)
	}
	if entries[0].CIDR != "10.0.0.5/32" || entries[0].Description != "admin host" || entries[0].AddedBy != "config" {
		t.Errorf("single-address entry = %+v, want normalized config entry", entries[0])
	}
	if entries[1].CIDR != "192.0.2.0/24" {
		t.Errorf("network entry = %+v, want normalized CIDR", entries[1])
	}
	warnings := strings.Join(cfg.Warnings(), "\n")
	for _, expected := range []string{"duplicate server.security.allowlist CIDR", "overly broad server.security.allowlist CIDR", "invalid server.security.allowlist CIDR"} {
		if !strings.Contains(warnings, expected) {
			t.Errorf("warnings do not include %q: %s", expected, warnings)
		}
	}
}

func TestLoadBrandingSEOAndWebUISettings(t *testing.T) {
	p := testPaths(t)
	contents := `server:
  branding:
    title: Example DNS
    tagline:
      en: English tagline
      de: Deutscher Slogan
    description: Long description
    logo: brand.svg
  seo:
    keywords: [dns, hosting]
    author: Example Team
    og_image: social.webp
    twitter_handle: '@example'
    title_separator: ' | '
    meta_tags:
      application-name: Example
    canonical: https://example.test/base
    noindex: true
    opengraph:
      enabled: false
      type: website
      site_name: Example DNS
    twitter:
      enabled: true
      card: summary
      creator: '@author'
    verification:
      google: google-token
      custom:
        - name: custom-verification
          content: custom-token
web:
  ui:
    theme: light
    accent: '#123ABC'
`
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Branding.Title != "Example DNS" || cfg.Server.Branding.Tagline.Resolve("de", "en") != "Deutscher Slogan" || cfg.Server.Branding.Description.Resolve("fr", "de") != "Long description" || cfg.Server.Branding.Logo != "brand.svg" {
		t.Fatalf("branding settings did not load: %+v", cfg.Server.Branding)
	}
	seo := cfg.Server.SEO
	if len(seo.Keywords) != 2 || seo.Author != "Example Team" || seo.OGImage != "social.webp" || seo.TwitterHandle != "@example" || seo.TitleSeparator != " | " || seo.MetaTags["application-name"] != "Example" || seo.Canonical != "https://example.test/base" || !seo.Noindex || seo.OpenGraph.Enabled || seo.Twitter.Card != "summary" || seo.Verification.Google != "google-token" || len(seo.Verification.Custom) != 1 {
		t.Fatalf("SEO settings did not load: %+v", seo)
	}
	if cfg.Web.UI.Theme != "light" || cfg.Web.UI.Accent != "#123ABC" {
		t.Fatalf("web.ui settings = %+v", cfg.Web.UI)
	}
}

func TestLoadMigratesLegacyBrandingAssetsToDataDirectory(t *testing.T) {
	p := testPaths(t)
	p.Data = filepath.Join(t.TempDir(), "data")
	oldDir := filepath.Join(p.Config, "assets")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatalf("create legacy assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "brand.svg"), []byte("<svg></svg>"), 0o644); err != nil {
		t.Fatalf("write legacy asset: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	newPath := filepath.Join(p.Data, "assets", "brand.svg")
	data, err := os.ReadFile(newPath)
	if err != nil || string(data) != "<svg></svg>" {
		t.Fatalf("migrated asset = %q, err %v", data, err)
	}
	info, err := os.Stat(newPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("migrated asset mode = %v, err %v", info, err)
	}
	assetsInfo, err := os.Stat(filepath.Join(p.Data, "assets"))
	if err != nil || assetsInfo.Mode().Perm() != 0o700 {
		t.Fatalf("assets directory mode = %v, err %v", assetsInfo, err)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("legacy assets directory remains after a clean migration: %v", err)
	}
	for _, warning := range cfg.Warnings() {
		if strings.Contains(warning, "legacy branding asset") {
			t.Fatalf("successful asset migration produced warning: %s", warning)
		}
	}
}

func TestLoadKeepsLegacyAssetWhenDataNameAlreadyExists(t *testing.T) {
	p := testPaths(t)
	p.Data = filepath.Join(t.TempDir(), "data")
	oldDir := filepath.Join(p.Config, "assets")
	newDir := filepath.Join(p.Data, "assets")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatalf("create legacy assets: %v", err)
	}
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		t.Fatalf("create data assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "brand.svg"), []byte("old"), 0o600); err != nil {
		t.Fatalf("write legacy asset: %v", err)
	}
	if err := os.WriteFile(filepath.Join(newDir, "brand.svg"), []byte("new"), 0o600); err != nil {
		t.Fatalf("write current asset: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(newDir, "brand.svg"))
	if err != nil || string(got) != "new" {
		t.Fatalf("existing data asset changed: %q, err %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(oldDir, "brand.svg")); err != nil || string(got) != "old" {
		t.Fatalf("conflicting legacy asset should remain for the operator: %q, err %v", got, err)
	}
	if len(cfg.Warnings()) == 0 || !strings.Contains(strings.Join(cfg.Warnings(), " "), "same name already exists") {
		t.Fatalf("name conflict did not produce a warning: %v", cfg.Warnings())
	}
}

func TestValidateBrandingAndWebUIRejectInvalidValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Branding.Title = " "
	cfg.Server.Branding.Logo = "../outside.svg"
	cfg.Server.SEO.Canonical = "http://example.test"
	cfg.Server.SEO.TitleSeparator = "separator-too-long"
	cfg.Server.SEO.MetaTags = map[string]string{"robots": "index,follow", "Bad Name": "value"}
	cfg.Web.UI.Theme = "sepia"
	cfg.Web.UI.Accent = "red"
	cfg.Validate()
	if cfg.Server.Branding.Title != DefaultApplicationName || cfg.Server.Branding.Logo != "" || cfg.Server.SEO.Canonical != "" || cfg.Server.SEO.TitleSeparator != " - " {
		t.Fatalf("invalid branding values were not reset: branding=%+v seo=%+v", cfg.Server.Branding, cfg.Server.SEO)
	}
	if len(cfg.Server.SEO.MetaTags) != 0 || cfg.Web.UI.Theme != "dark" || cfg.Web.UI.Accent != "" {
		t.Fatalf("invalid meta or UI values were not reset: meta=%v ui=%+v", cfg.Server.SEO.MetaTags, cfg.Web.UI)
	}
	if len(cfg.Warnings()) == 0 {
		t.Fatal("invalid branding values must produce validation warnings")
	}
}

func TestOutputEnvironmentOverridesConfigAtLoad(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  output:\n    color: no\n    emoji: false\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("REDXT_OUTPUT_COLOR", "yes")
	t.Setenv("REDXT_OUTPUT_EMOJI", "true")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Output.Color != "yes" || cfg.Server.Output.Emoji == nil || !*cfg.Server.Output.Emoji {
		t.Fatalf("output environment override = %+v", cfg.Server.Output)
	}
}

func TestOutputColorAcceptsBooleanHandlingValues(t *testing.T) {
	for _, value := range []string{"on", "yes", "true", "1", "enabled", "yep", "yup", "yeah", "affirmative", "aye", "si", "oui", "da", "hai", "totally", "sure", "ok", "accept", "allow", "grant", "y", "t", "off", "no", "false", "0", "disabled", "nope", "nah", "nay", "negative", "nein", "non", "niet", "iie", "lie", "noway", "never", "deny", "reject", "block", "revoke", "n", "f"} {
		t.Run(value, func(t *testing.T) {
			p := testPaths(t)
			contents := "server:\n  output:\n    color: " + value + "\n"
			if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Server.Output.Color != value {
				t.Fatalf("output.color = %q, want %q", cfg.Server.Output.Color, value)
			}
			for _, warning := range cfg.Warnings() {
				if strings.Contains(warning, "server.output.color") {
					t.Fatalf("valid output.color produced a warning: %s", warning)
				}
			}
		})
	}
}

func TestInvalidOutputColorEnvironmentFallsBackToConfig(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  output:\n    color: sure\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("REDXT_OUTPUT_COLOR", "always")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Output.Color != "sure" {
		t.Fatalf("output.color = %q, want config fallback %q", cfg.Server.Output.Color, "sure")
	}
	if got := cfg.Source("server.output.color"); got == "environment variable REDXT_OUTPUT_COLOR" {
		t.Fatalf("invalid environment override was recorded as source: %q", got)
	}
	if len(cfg.Warnings()) == 0 {
		t.Fatal("invalid environment override must warn")
	}
}

func TestConfigYAMLBooleanAliasesAndInvalidLayerFallback(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DNS.Enabled = false
	defaults := *DefaultConfig()
	if err := unmarshalConfigYAML([]byte("dns:\n  enabled: sure\nserver:\n  output:\n    emoji: affirmative\n"), cfg, defaults, "base.yml"); err != nil {
		t.Fatalf("load extended boolean: %v", err)
	}
	if !cfg.DNS.Enabled {
		t.Fatal("extended truthy YAML boolean was not accepted")
	}
	if cfg.Server.Output.Emoji == nil || !*cfg.Server.Output.Emoji {
		t.Fatal("extended truthy YAML pointer boolean was not accepted")
	}
	if err := unmarshalConfigYAML([]byte("dns:\n  enabled: invalid\nserver:\n  output:\n    emoji: invalid\n"), cfg, defaults, "override.yml"); err != nil {
		t.Fatalf("load invalid override: %v", err)
	}
	if !cfg.DNS.Enabled || cfg.Server.Output.Emoji == nil || !*cfg.Server.Output.Emoji {
		t.Fatal("invalid YAML override did not preserve the lower-layer value")
	}
}

func TestCacheURLSeedsDriverFromSchemeOnFirstRun(t *testing.T) {
	for _, tt := range []struct {
		url    string
		driver string
	}{
		{url: "unix:///run/valkey/valkey.sock", driver: "valkey"},
		{url: "valkeys://cache.example.test:6379/0", driver: "valkey"},
		{url: "rediss://cache.example.test:6379/0", driver: "redis"},
	} {
		t.Run(tt.url, func(t *testing.T) {
			p := testPaths(t)
			t.Setenv("CACHE_URL", tt.url)
			cfg, err := Load(p)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Server.Cache.URL != tt.url || cfg.Server.Cache.Type != tt.driver {
				t.Fatalf("cache config = url %q type %q, want URL %q type %q", cfg.Server.Cache.URL, cfg.Server.Cache.Type, tt.url, tt.driver)
			}
		})
	}
}

func TestSeparateCacheEnvironmentSeedsFirstRunFields(t *testing.T) {
	for _, name := range []string{"CACHE_URL", "CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
		t.Setenv(name, "")
	}
	t.Setenv("CACHE_TYPE", "ReDiS")
	t.Setenv("CACHE_HOST", "cache.example.test")
	t.Setenv("CACHE_PORT", "6381")
	t.Setenv("CACHE_DB", "4")
	t.Setenv("CACHE_USER", "cache-user")
	t.Setenv("CACHE_PASSWORD", "typed password")

	c := DefaultConfig()
	c.applyInitEnv(true)
	cache := c.Server.Cache
	if cache.Type != "redis" || cache.Host != "cache.example.test" || cache.Port != 6381 || cache.DB != 4 || cache.Username != "cache-user" || cache.Password != "typed password" || cache.URL != "" {
		t.Fatalf("separate cache environment = %+v", cache)
	}

	existing := DefaultConfig()
	existing.applyInitEnv(false)
	if existing.Server.Cache.Type != DefaultConfig().Server.Cache.Type || existing.Server.Cache.Host != DefaultConfig().Server.Cache.Host || existing.Server.Cache.Password != "" {
		t.Fatalf("separate cache environment changed a later run: %+v", existing.Server.Cache)
	}
}

func TestCacheURLWinsOverSeparateCacheEnvironment(t *testing.T) {
	for _, name := range []string{"CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
		t.Setenv(name, "ignored-"+name)
	}
	t.Setenv("CACHE_URL", "valkey://cache.example.test:6379/0")
	c := DefaultConfig()
	c.applyInitEnv(true)
	if c.Server.Cache.URL != "valkey://cache.example.test:6379/0" || c.Server.Cache.Type != "valkey" || c.Server.Cache.Host != DefaultConfig().Server.Cache.Host {
		t.Fatalf("CACHE_URL did not take precedence: %+v", c.Server.Cache)
	}
	if len(c.Warnings()) != 1 {
		t.Fatalf("warnings = %v, want one precedence warning", c.Warnings())
	}
	for _, name := range []string{"CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"} {
		if !strings.Contains(c.Warnings()[0], name) {
			t.Errorf("precedence warning %q omits %s", c.Warnings()[0], name)
		}
	}
	if strings.Contains(c.Warnings()[0], "ignored-") {
		t.Fatalf("precedence warning exposed an environment value: %q", c.Warnings()[0])
	}
}

func TestUnixCacheHostKeepsCredentialsAndDatabaseSeparate(t *testing.T) {
	p := testPaths(t)
	for _, name := range []string{"CACHE_URL", "CACHE_TYPE"} {
		t.Setenv(name, "")
	}
	t.Setenv("CACHE_HOST", "unix:///run/valkey/valkey.sock")
	t.Setenv("CACHE_PORT", "6389")
	t.Setenv("CACHE_DB", "4")
	t.Setenv("CACHE_USER", "cache-user")
	t.Setenv("CACHE_PASSWORD", "typed @ password")
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Server.Cache.URL != "" || c.Server.Cache.Host != "unix:///run/valkey/valkey.sock" || c.Server.Cache.Port != DefaultConfig().Server.Cache.Port || c.Server.Cache.DB != 4 || c.Server.Cache.Username != "cache-user" || c.Server.Cache.Password != "typed @ password" {
		t.Fatalf("cache config = %+v; want socket host and separate credentials/database", c.Server.Cache)
	}
	ignoredPortWarnings := 0
	for _, warning := range c.Warnings() {
		if strings.Contains(warning, "ignoring CACHE_PORT") {
			ignoredPortWarnings++
		}
	}
	if ignoredPortWarnings != 1 {
		t.Fatalf("CACHE_PORT warnings = %v, want one ignored-port warning", c.Warnings())
	}
	server, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(server), "typed @ password") || !strings.Contains(string(secrets), "typed @ password") {
		t.Fatal("Unix cache password was not kept in secrets.yml")
	}
	for _, want := range []string{
		"type: valkey",
		"host: unix:///run/valkey/valkey.sock",
		"db: 4",
		"username: cache-user",
	} {
		if !strings.Contains(string(server), want) {
			t.Errorf("server.yml is missing first-run cache setting %q", want)
		}
	}
	if strings.Contains(string(server), "url: unix:///run/valkey/valkey.sock") {
		t.Fatal("Unix cache socket was persisted in server.cache.url instead of host")
	}
}

func TestClusterPruneAfterDurationSyntaxAndFallback(t *testing.T) {
	for _, tt := range []struct {
		name string
		raw  string
		want time.Duration
	}{
		{name: "bare hours", raw: "2", want: 2 * time.Hour},
		{name: "minutes", raw: "60m", want: time.Hour},
		{name: "days", raw: "2d", want: 48 * time.Hour},
		{name: "disabled", raw: "0", want: 0},
		{name: "below minimum", raw: "30s", want: time.Hour},
		{name: "invalid", raw: "not-a-duration", want: time.Hour},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := testPaths(t)
			contents := "server:\n  cluster:\n    prune_after: " + tt.raw + "\n"
			if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if got := cfg.Server.Cluster.PruneAfter.Duration(); got != tt.want {
				t.Fatalf("prune_after = %s, want %s", got, tt.want)
			}
			if got := cfg.Server.Scheduler.Tasks["cluster_prune"].Schedule; got != "@every 1m" {
				t.Fatalf("cluster_prune schedule = %q, want @every 1m", got)
			}
		})
	}
}

func TestSchedulerTaskTimeoutUsesConfigAndDefaultsInvalidValues(t *testing.T) {
	p := testPaths(t)
	contents := "server:\n  scheduler:\n    tasks:\n      database_check:\n        timeout: 5m\n      disk_check:\n        timeout: -1s\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Server.Scheduler.Tasks["database_check"].Timeout.Duration(); got != 5*time.Minute {
		t.Fatalf("database_check task = %+v, warnings=%v, want timeout 5m", cfg.Server.Scheduler.Tasks["database_check"], cfg.Warnings())
	}
	if got := cfg.Server.Scheduler.Tasks["disk_check"].Timeout.Duration(); got != time.Hour {
		t.Fatalf("disk_check timeout = %s, want 1h default", got)
	}
	if !strings.Contains(strings.Join(cfg.Warnings(), "\n"), "server.scheduler.tasks.disk_check.timeout") {
		t.Fatal("invalid task timeout warning did not identify its key")
	}
}

func TestBackupRetentionUsesServerBackupSection(t *testing.T) {
	p := testPaths(t)
	contents := "server:\n  backup:\n    retention:\n      max_backups: 3\n      keep_weekly: 2\n  scheduler:\n    tasks:\n      backup_daily:\n        retention:\n          max_backups: 5\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Server.Backup.Retention; got.MaxBackups != 3 || got.KeepWeekly != 2 {
		t.Fatalf("server.backup.retention = %+v, want max_backups 3 and keep_weekly 2", got)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if !strings.Contains(string(saved), "max_backups: 3") || !strings.Contains(string(saved), "retention:") {
		t.Fatalf("server.yml omitted server.backup.retention:\n%s", saved)
	}
	if strings.Contains(string(saved), "backup_daily:") {
		t.Fatalf("server.yml changed an unrelated scheduler task:\n%s", saved)
	}
}

func TestLoadMigratesPrivacySettingsToAreaFile(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  port: 6444\n  privacy:\n    data:\n      sold: true\n    retention:\n      period: custom retention\n    cookies:\n      preferences_enabled: false\n      analytics_enabled: true\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Server.Privacy.Data.Sold || cfg.Server.Privacy.Retention.Period != "custom retention" || cfg.Server.Privacy.Cookies.PreferencesEnabled || !cfg.Server.Privacy.Cookies.AnalyticsEnabled {
		t.Fatalf("privacy values after migration = %+v", cfg.Server.Privacy)
	}
	serverYAML, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read migrated server.yml: %v", err)
	}
	if !strings.Contains(string(serverYAML), "  privacy:") {
		t.Fatalf("server.yml did not retain privacy settings where they were written:\n%s", serverYAML)
	}
	if _, err := os.Stat(filepath.Join(p.Config, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("loading server.yml created a drop-in directory: %v", err)
	}
}

func TestInvalidPrivacyLayerValueFallsThroughAndWarns(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Privacy.Consent.Message = "lower layer consent message"
	invalid := strings.Repeat("x", 2001)
	data := []byte("server:\n  privacy:\n    consent:\n      message: " + invalid + "\n")
	if err := unmarshalConfigYAML(data, cfg, *DefaultConfig(), "server.d/privacy.yml"); err != nil {
		t.Fatalf("unmarshalConfigYAML: %v", err)
	}
	if got := cfg.Server.Privacy.Consent.Message; got != "lower layer consent message" {
		t.Fatalf("invalid message replaced lower-layer value with %q", got)
	}
	warnings := cfg.Warnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "key server.privacy.consent.message") || !strings.Contains(warnings[0], "using the next lower value") {
		t.Fatalf("privacy validation warnings = %v", warnings)
	}
}

func TestPrivacyConsentUsesFlatSchema(t *testing.T) {
	cfg := DefaultConfig()
	data := []byte("server:\n  privacy:\n    consent:\n      policy_text: Updated policy\n      policy_url: /privacy/policy\n      policy_version: 2.1\n      buttons_accept: Continue\n      buttons_decline: No thanks\n")
	if err := unmarshalConfigYAML(data, cfg, *DefaultConfig(), "server.yml"); err != nil {
		t.Fatalf("unmarshalConfigYAML: %v", err)
	}
	consent := cfg.Server.Privacy.Consent
	if consent.PolicyText != "Updated policy" || consent.PolicyURL != "/privacy/policy" || consent.PolicyVersion != "2.1" || consent.ButtonsAccept != "Continue" || consent.ButtonsDecline != "No thanks" {
		t.Fatalf("flat consent settings = %+v", consent)
	}
}

func TestValidatePrivacyEnforcesListLimitsAndHTTPSPolicyURLs(t *testing.T) {
	value := DefaultConfig().Server.Privacy
	value.Data.Sharing = make([]SharingCondition, 21)
	if err := ValidatePrivacy(value); err == nil || !strings.Contains(err.Error(), "server.privacy.data.sharing") {
		t.Fatalf("ValidatePrivacy() error = %v, want sharing limit", err)
	}
	value = DefaultConfig().Server.Privacy
	value.ThirdParty.Services = []ThirdPartyService{{Name: "Metrics", Purpose: "Analytics", DataSent: "Usage data", PolicyURL: "/privacy"}}
	if err := ValidatePrivacy(value); err == nil || !strings.Contains(err.Error(), "policy_url") {
		t.Fatalf("ValidatePrivacy() error = %v, want HTTPS policy URL requirement", err)
	}
}

func TestLoadRenamesLegacyDropInDirectoryWithoutSplittingSettings(t *testing.T) {
	p := testPaths(t)
	original := "server:\n  port: 6444\n  privacy:\n    retention:\n      period: server value\ncustom:\n  label: moved\n"
	if err := os.WriteFile(p.ConfigFile, []byte(original), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	areaDir := filepath.Join(p.Config, "yaml.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatalf("create area directory: %v", err)
	}
	privacyPath := filepath.Join(areaDir, "privacy.yml")
	if err := os.WriteFile(privacyPath, []byte("server:\n  privacy:\n    retention:\n      period: owner value\n"), 0o600); err != nil {
		t.Fatalf("write canonical owner file: %v", err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Server.Privacy.Retention.Period; got != "owner value" {
		t.Fatalf("effective drop-in value = %q, want owner value", got)
	}
	serverYAML, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if string(serverYAML) != original {
		t.Fatalf("server.yml was rewritten or split:\n%s", serverYAML)
	}
	newDropIn := filepath.Join(p.Config, "server.d", "privacy.yml")
	if _, err := os.Stat(filepath.Join(areaDir, "privacy.yml")); !os.IsNotExist(err) {
		t.Fatalf("legacy directory was not renamed: %v", err)
	}
	dropInData, err := os.ReadFile(newDropIn)
	if err != nil || string(dropInData) != "server:\n  privacy:\n    retention:\n      period: owner value\n" {
		t.Fatalf("legacy drop-in changed during rename: %s (err %v)", dropInData, err)
	}
}

func TestLoadMigrationPreservesOrdinaryDropInOwnership(t *testing.T) {
	p := testPaths(t)
	original := "server:\n  port: 6444\n  privacy:\n    data:\n      sold: true\n    retention:\n      period: server value\n"
	if err := os.WriteFile(p.ConfigFile, []byte(original), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	areaDir := filepath.Join(p.Config, "yaml.d")
	if err := os.Mkdir(areaDir, 0o700); err != nil {
		t.Fatalf("create area directory: %v", err)
	}
	dropInPath := filepath.Join(areaDir, "90-operator.yml")
	dropIn := "server:\n  privacy:\n    retention:\n      period: operator value\n"
	if err := os.WriteFile(dropInPath, []byte(dropIn), 0o600); err != nil {
		t.Fatalf("write operator drop-in: %v", err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Server.Privacy.Retention.Period; got != "operator value" {
		t.Fatalf("effective drop-in value = %q, want operator value", got)
	}
	serverYAML, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if string(serverYAML) != original {
		t.Fatalf("server.yml changed while loading drop-ins:\n%s", serverYAML)
	}
	newDropInPath := filepath.Join(p.Config, "server.d", filepath.Base(dropInPath))
	unchangedDropIn, err := os.ReadFile(newDropInPath)
	if err != nil {
		t.Fatalf("read operator drop-in: %v", err)
	}
	if string(unchangedDropIn) != dropIn {
		t.Fatalf("ordinary drop-in changed during rename:\n%s", unchangedDropIn)
	}
	if _, err := os.Stat(filepath.Join(p.Config, "server.d", "privacy.yml")); !os.IsNotExist(err) {
		t.Fatalf("server created a drop-in while loading settings: %v", err)
	}
}

func TestLoadExtraUsernameBlocklist(t *testing.T) {
	p := testPaths(t)
	contents := "server:\n  users:\n    username_blocklist_extra:\n      - '  BrandName  '\n      - 'Ｔｅｓｔ'\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"brandname", "test"}
	got := cfg.Server.Users.UsernameBlocklistExtra
	if len(got) != len(want) {
		t.Fatalf("username_blocklist_extra = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("username_blocklist_extra = %#v, want %#v", got, want)
		}
	}
}

func TestLoadSecurityTokenPolicy(t *testing.T) {
	p := testPaths(t)
	contents := `server:
  security:
    tokens:
      default_expiry: 7d
      max_expiry: 180d
      rotation_reminder: 45d
`
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := cfg.Server.Security.Tokens
	if got.DefaultExpiry.Duration() != 7*24*time.Hour || got.MaxExpiry.Duration() != 180*24*time.Hour || got.RotationReminder.Duration() != 45*24*time.Hour {
		t.Fatalf("loaded security token policy = %+v", got)
	}
}

func TestLoadComplianceRaisesPasswordPolicyMinimums(t *testing.T) {
	p := testPaths(t)
	contents := `server:
  compliance:
    hipaa: true
  security:
    password:
      min_length: 9
      max_age_days: 30
      history_count: 4
`
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	policy := cfg.Server.Security.Password
	if !cfg.Server.Compliance.HIPAA || policy.MinLength != 12 || !policy.RequireUppercase || !policy.RequireNumber || !policy.RequireSpecial || policy.MaxAgeDays != 90 || policy.HistoryCount != 12 {
		t.Fatalf("compliance password policy = %+v, compliance = %+v", policy, cfg.Server.Compliance)
	}
}

func TestLoadValidatesMFAMethodsAgainstSupportedFactors(t *testing.T) {
	p := testPaths(t)
	contents := "server:\n  security:\n    mfa:\n      enabled: true\n      methods: [unknown]\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Server.Security.MFA.Enabled || len(cfg.Server.Security.MFA.Methods) != 1 || cfg.Server.Security.MFA.Methods[0] != "totp" {
		t.Fatalf("invalid MFA methods were not replaced by defaults: %+v", cfg.Server.Security.MFA)
	}
	warnings := cfg.Warnings()
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "server.security.mfa.methods") {
		t.Fatalf("MFA validation warnings = %v", warnings)
	}
}

func TestLoadRestoreLimits(t *testing.T) {
	p := testPaths(t)
	contents := `server:
  restore:
    max_archive_size: 64M
    max_expanded_size: 256M
    max_files: 250
    max_path_length: 8192
`
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := cfg.Server.Restore
	if got.MaxArchiveSize.Bytes() != 64<<20 || got.MaxExpandedSize.Bytes() != 256<<20 || got.MaxFiles != 250 || got.MaxPathLength != 8192 {
		t.Fatalf("loaded restore limits = %+v", got)
	}
}

func TestLoadMovesCredentialsFromServerFileToSecrets(t *testing.T) {
	p := testPaths(t)
	contents := `server:
  port: 6444
  token: operator-secret
  security:
    encryption_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    encryption_key_version: 1
  notifications:
    email:
      smtp:
        password: smtp-secret
  cache:
    password: cache-secret
    url: redis://:cache-url-secret@cache.example.test:6379/0
  database:
    password: database-secret
    token: database-token-secret
    url: postgres://redxt:database-url-secret@db.example.test/redxt
  backup:
    encryption:
      password: backup-secret
  pages:
    contact:
      captcha: recaptcha
      captcha_site_key: public-site-key
      captcha_secret_key: private-captcha-secret
  metrics:
    auth:
      tokens:
        prometheus: metrics-secret
  contact:
    admin:
      webhooks:
        telegram: https://hooks.example.test/telegram-secret
data:
  cve:
    api_key: cve-api-secret
`
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Token != "operator-secret" || cfg.Server.Security.EncryptionKey != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" || cfg.Server.Notifications.Email.SMTP.Password != "smtp-secret" || cfg.Server.Cache.Password != "cache-secret" || cfg.Server.Database.Password != "database-secret" || cfg.Server.Database.Token != "database-token-secret" || cfg.Server.Backup.Encryption.Password != "backup-secret" || cfg.Server.Pages.Contact.CaptchaSecretKey != "private-captcha-secret" || cfg.Data.CVE.APIKey != "cve-api-secret" || cfg.Server.Metrics.Auth.Tokens.Prometheus != "metrics-secret" || cfg.Server.Contact.Admin.Webhooks["telegram"] != "https://hooks.example.test/telegram-secret" {
		t.Fatalf("loaded config did not retain secret values: %#v", cfg.Server)
	}
	serverData, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	secretsPath := filepath.Join(p.Config, "secrets.yml")
	secretData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	for _, value := range []string{"operator-secret", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "smtp-secret", "cache-secret", "cache-url-secret", "database-secret", "database-token-secret", "database-url-secret", "private-captcha-secret", "cve-api-secret", "metrics-secret", "telegram-secret"} {
		if strings.Contains(string(serverData), value) {
			t.Errorf("server.yml contains secret value %q", value)
		}
		if !strings.Contains(string(secretData), value) {
			t.Errorf("secrets.yml is missing secret value %q", value)
		}
	}
	pageData, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if !strings.Contains(string(pageData), "public-site-key") || strings.Contains(string(secretData), "public-site-key") {
		t.Fatal("public captcha site key must stay in its owning pages.yml, outside secrets.yml")
	}
	if !strings.Contains(string(secretData), "encryption_password: enc:v1:") || strings.Contains(string(secretData), "backup-secret") {
		t.Errorf("backup password is not encrypted under its Secrets File inventory key:\n%s", secretData)
	}
	for path, want := range map[string]os.FileMode{p.ConfigFile: 0o600, secretsPath: 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("mode %s = %o, want %o", path, info.Mode().Perm(), want)
		}
	}
}

func TestSecretsFileWinsAndCannotOverrideNonSecretSettings(t *testing.T) {
	p := testPaths(t)
	serverYAML := "server:\n  port: 6444\n  security:\n    encryption_key: from-server\n"
	if err := os.WriteFile(p.ConfigFile, []byte(serverYAML), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	secretsYAML := "server:\n  security:\n    encryption_key: from-secrets\n    encryption_key_version: 2\n  port: 6550\n"
	secretsPath := filepath.Join(p.Config, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte(secretsYAML), 0o644); err != nil {
		t.Fatalf("write secrets.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Security.EncryptionKey != "from-secrets" || cfg.Server.Security.EncryptionKeyVersion != 2 {
		t.Fatalf("secrets values = %#v, want last-file values", cfg.Server.Security)
	}
	if got := cfg.Source("server.security.encryption_key"); got != secretsPath {
		t.Fatalf("encryption key source = %q, want %q", got, secretsPath)
	}
	if cfg.Server.Port != 6444 {
		t.Fatalf("server.port = %d, secrets.yml must not override non-secret values", cfg.Server.Port)
	}
	info, err := os.Stat(secretsPath)
	if err != nil {
		t.Fatalf("stat secrets.yml: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets.yml mode = %o, want 600", info.Mode().Perm())
	}
}

func TestProviderSecretsMergeByNameAndStayOutOfServerConfig(t *testing.T) {
	p := testPaths(t)
	serverYAML := `server:
  port: 6444
  auth:
    oidc:
      enabled: true
      providers:
        - name: forge
          display_name: Forge
          client_id: forge-client
          client_secret: from-server
          scopes: [openid, profile]
    ldap:
      enabled: true
      providers:
        - name: company
          server: ldaps://directory.example.test
          bind_password: ldap-from-server
    saml:
      enabled: true
      providers:
        - name: generated
          auto_generate_cert: true
          entity_id: generated-entity
          sp_private_key_pem: saml-from-server
        - name: operator-key
          auto_generate_cert: false
          sp_key_path: operator.key
`
	if err := os.WriteFile(p.ConfigFile, []byte(serverYAML), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	secretsYAML := `server:
  security:
    encryption_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    encryption_key_version: 1
  auth:
    oidc:
      providers:
        - name: forge
          client_secret: from-secrets
          client_id: must-not-override
        - name: second
          client_secret: second-secret
    ldap:
      providers:
        - name: company
          bind_password: ldap-from-secrets
    saml:
      providers:
        - name: generated
          sp_private_key_pem: saml-from-secrets
          entity_id: must-not-override
`
	secretsPath := filepath.Join(p.Config, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte(secretsYAML), 0o600); err != nil {
		t.Fatalf("write secrets.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	oidc := cfg.Server.Auth.OIDC.Providers
	if len(oidc) != 2 || oidc[0]["name"] != "forge" || oidc[0]["client_secret"] != "from-secrets" || oidc[0]["client_id"] != "forge-client" || oidc[1]["name"] != "second" || oidc[1]["client_secret"] != "second-secret" {
		t.Fatalf("OIDC providers after name merge = %#v", oidc)
	}
	ldap := cfg.Server.Auth.LDAP.Providers
	if len(ldap) != 1 || ldap[0]["name"] != "company" || ldap[0]["server"] != "ldaps://directory.example.test" || ldap[0]["bind_password"] != "ldap-from-secrets" {
		t.Fatalf("LDAP providers after name merge = %#v", ldap)
	}
	saml := cfg.Server.Auth.SAML.Providers
	if len(saml) != 2 || saml[0]["sp_private_key_pem"] != "saml-from-secrets" || saml[0]["entity_id"] != "generated-entity" || saml[1]["sp_key_path"] != "operator.key" {
		t.Fatalf("SAML providers after secret merge = %#v", saml)
	}
	if _, exists := saml[1]["sp_private_key_pem"]; exists {
		t.Fatal("operator-supplied SAML key file was replaced by a generated private key")
	}
	serverData, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	for _, value := range []string{"from-server", "from-secrets", "second-secret", "ldap-from-server", "ldap-from-secrets", "saml-from-server", "saml-from-secrets"} {
		if strings.Contains(string(serverData), value) {
			t.Errorf("server.yml contains provider secret %q", value)
		}
	}
	secretData, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	for _, value := range []string{"from-secrets", "second-secret", "ldap-from-secrets"} {
		if !strings.Contains(string(secretData), value) {
			t.Errorf("secrets.yml is missing provider secret %q", value)
		}
	}
	if strings.Contains(string(secretData), "saml-from-secrets") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatal("SAML private key was not encrypted at rest")
	}
	reloaded, err := Load(p)
	if err != nil {
		t.Fatalf("reload encrypted SAML key: %v", err)
	}
	if got := reloaded.Server.Auth.SAML.Providers[0]["sp_private_key_pem"]; got != "saml-from-secrets" {
		t.Fatalf("decrypted SAML private key = %#v", got)
	}
	if strings.Contains(string(secretData), "must-not-override") {
		t.Error("secrets.yml accepted a non-secret provider field")
	}
}

func TestExternalAuthProviderEnabledDefaults(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Auth.OIDC.Providers = []map[string]any{
		{"name": "default-enabled"},
		{"name": "explicitly-disabled", "enabled": false},
		{"name": "invalid-enabled", "enabled": "yes"},
	}
	cfg.Server.Auth.LDAP.Providers = []map[string]any{{"name": "ldap"}}
	cfg.Server.Auth.SAML.Providers = []map[string]any{{"name": "saml"}}

	cfg.Validate()

	if cfg.Server.Auth.OIDC.Enabled || cfg.Server.Auth.LDAP.Enabled || cfg.Server.Auth.SAML.Enabled {
		t.Fatal("external auth families must remain disabled by default")
	}
	if got := cfg.Server.Auth.OIDC.Providers[0]["enabled"]; got != true {
		t.Errorf("provider without enabled = %#v, want true", got)
	}
	if got := cfg.Server.Auth.OIDC.Providers[1]["enabled"]; got != false {
		t.Errorf("explicitly disabled provider = %#v, want false", got)
	}
	if got := cfg.Server.Auth.OIDC.Providers[2]["enabled"]; got != true {
		t.Errorf("invalid enabled value = %#v, want true", got)
	}
	if got := cfg.Server.Auth.LDAP.Providers[0]["enabled"]; got != true {
		t.Errorf("LDAP provider without enabled = %#v, want true", got)
	}
	if got := cfg.Server.Auth.SAML.Providers[0]["enabled"]; got != true {
		t.Errorf("SAML provider without enabled = %#v, want true", got)
	}
	if len(cfg.Warnings()) == 0 {
		t.Fatal("invalid provider enabled value must produce a warning")
	}
}

func TestLoadMergesOrderedAreaDropInsAndRestrictsPermissions(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  users:\n    username_blocklist_extra:\n      - base-entry\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	dir := filepath.Join(p.Config, "server.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("create server.d: %v", err)
	}
	first := filepath.Join(dir, "10-first.yml")
	later := filepath.Join(dir, "20-later.yaml")
	for path, value := range map[string]string{
		first: "server:\n  users:\n    username_blocklist_extra:\n      - first-entry\n",
		later: "server:\n  users:\n    username_blocklist_extra:\n      - later-entry\n",
	} {
		if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := cfg.Server.Users.UsernameBlocklistExtra
	if len(got) != 1 || got[0] != "later-entry" {
		t.Fatalf("username_blocklist_extra = %#v, want the later drop-in's replacement list", got)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, first: 0o600, later: 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode %s = %o, want %o", path, got, want)
		}
	}
}

func TestLoadFallsBackWhenDropInSemanticValueIsInvalid(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: 8091\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	dir := filepath.Join(p.Config, "server.d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("create server.d: %v", err)
	}
	dropIn := filepath.Join(dir, "ports.yml")
	if err := os.WriteFile(dropIn, []byte("server:\n  port: 70000\n"), 0o600); err != nil {
		t.Fatalf("write drop-in: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 8091 {
		t.Fatalf("server.port = %d, want lower-priority value 8091", cfg.Server.Port)
	}
	warnings := strings.Join(cfg.Warnings(), "\n")
	for _, want := range []string{dropIn, "line 2", "server.port", "next lower value"} {
		if !strings.Contains(warnings, want) {
			t.Errorf("warnings do not identify %q:\n%s", want, warnings)
		}
	}
}

func TestLoadMovesDropInSecretsToSecretsFile(t *testing.T) {
	p := testPaths(t)
	dir := filepath.Join(p.Config, "server.d")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("create yaml.d: %v", err)
	}
	dropInPath := filepath.Join(dir, "accounts.yml")
	dropIn := `server:
  notifications:
    email:
      smtp:
        password: smtp-drop-in-secret
  auth:
    oidc:
      providers:
        - name: forge
          issuer: https://identity.example.test
          client_id: redxt
          client_secret: oidc-drop-in-secret
`
	if err := os.WriteFile(dropInPath, []byte(dropIn), 0o600); err != nil {
		t.Fatalf("write drop-in: %v", err)
	}
	if _, err := Load(p); err != nil {
		t.Fatalf("Load: %v", err)
	}
	cleaned, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatalf("read migrated drop-in: %v", err)
	}
	if strings.Contains(string(cleaned), "smtp-drop-in-secret") || strings.Contains(string(cleaned), "oidc-drop-in-secret") {
		t.Fatalf("drop-in still contains credentials after migration:\n%s", cleaned)
	}
	if !strings.Contains(string(cleaned), "client_id: redxt") || !strings.Contains(string(cleaned), "issuer: https://identity.example.test") {
		t.Fatalf("drop-in migration removed non-secret provider settings:\n%s", cleaned)
	}
	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	for _, value := range []string{"smtp-drop-in-secret", "oidc-drop-in-secret"} {
		if !strings.Contains(string(secrets), value) {
			t.Errorf("secrets.yml is missing migrated value %q:\n%s", value, secrets)
		}
	}
}

func TestLoadDefersSecretMigrationWhenSecretsFileIsUnparseable(t *testing.T) {
	p := testPaths(t)
	serverYAML := "server:\n  notifications:\n    email:\n      smtp:\n        password: source-secret\n"
	if err := os.WriteFile(p.ConfigFile, []byte(serverYAML), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	secretsPath := filepath.Join(p.Config, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server: [unterminated\n"), 0o600); err != nil {
		t.Fatalf("write malformed secrets.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load with malformed secrets.yml: %v", err)
	}
	if cfg.Server.Notifications.Email.SMTP.Password != "source-secret" {
		t.Fatalf("loaded SMTP password = %q, want source value while migration is deferred", cfg.Server.Notifications.Email.SMTP.Password)
	}
	if !cfg.SecretsUnavailable() || cfg.SecretsFile() != secretsPath || cfg.SecretsErrorLine() == 0 {
		t.Fatalf("secrets status = (unavailable %v, path %q, line %d), want the unreadable file and parser line", cfg.SecretsUnavailable(), cfg.SecretsFile(), cfg.SecretsErrorLine())
	}
	if !hasWarning(cfg.Warnings(), secretsPath, "unparseable") {
		t.Fatalf("warnings = %v, want malformed secrets.yml warning", cfg.Warnings())
	}
	serverAfter, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml after Load: %v", err)
	}
	if string(serverAfter) != serverYAML {
		t.Fatalf("server.yml changed before the secret could be safely persisted:\n%s", serverAfter)
	}
	secretsAfter, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read secrets.yml after Load: %v", err)
	}
	if string(secretsAfter) != "server: [unterminated\n" {
		t.Fatalf("malformed secrets.yml was overwritten: %q", secretsAfter)
	}
}

func TestLoadPreservesInvalidOperatorToken(t *testing.T) {
	p := testPaths(t)
	secretsPath := filepath.Join(p.Config, "secrets.yml")
	invalid := "server:\n  token: invalid-token\n"
	if err := os.WriteFile(secretsPath, []byte(invalid), 0o600); err != nil {
		t.Fatalf("write secrets.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if cfg.Server.Token != "invalid-token" {
		t.Fatalf("server.token = %q, want the invalid value preserved", cfg.Server.Token)
	}
	if cfg.SecretsUnavailable() {
		t.Fatal("valid YAML secrets file reported unavailable")
	}
}

func TestLoadExplicitNullFallsBackToLowerConfigLayer(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("dns:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	dir := filepath.Join(p.Config, "yaml.d")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("create yaml.d: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "override.yml"), []byte("dns:\n  enabled: null\n"), 0o600); err != nil {
		t.Fatalf("write drop-in: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DNS.Enabled {
		t.Fatal("dns.enabled null did not preserve the lower server.yml value")
	}
	if !hasWarning(cfg.Warnings(), filepath.Join(p.Config, "server.d", "override.yml"), "dns.enabled") {
		t.Fatalf("warnings = %v, want source and key for explicit null", cfg.Warnings())
	}
}

func TestLoadInvalidDropInScalarFallsBackToLowerLayer(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "wrong type", body: "dns:\n  enabled: not-a-bool\n"},
		{name: "duplicate", body: "dns:\n  enabled: true\n  enabled: true\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := testPaths(t)
			if err := os.WriteFile(p.ConfigFile, []byte("dns:\n  enabled: false\n"), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			dir := filepath.Join(p.Config, "server.d")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatalf("create server.d: %v", err)
			}
			dropIn := filepath.Join(dir, "override.yml")
			if err := os.WriteFile(dropIn, []byte(tt.body), 0o600); err != nil {
				t.Fatalf("write drop-in: %v", err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.DNS.Enabled {
				t.Fatal("invalid drop-in value did not preserve the lower server.yml value")
			}
			if !hasWarning(cfg.Warnings(), dropIn, "dns.enabled") {
				t.Fatalf("warnings = %v, want source and key", cfg.Warnings())
			}
		})
	}
}

func TestLoadDuplicateScalarKeyResetsOnlyThatKey(t *testing.T) {
	p := testPaths(t)
	contents := "dns:\n  enabled: false\n  enabled: false\n  port: 5353\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.DNS.Enabled || cfg.DNS.Port != 5353 {
		t.Fatalf("config after duplicate key = enabled %t, port %d; want true, 5353", cfg.DNS.Enabled, cfg.DNS.Port)
	}
	if !hasWarning(cfg.Warnings(), p.ConfigFile, "dns.enabled") {
		t.Fatalf("warnings = %v, want the source and invalid key", cfg.Warnings())
	}
}

func TestLoadWrongYAMLTypeResetsOnlyThatKey(t *testing.T) {
	p := testPaths(t)
	contents := "dns:\n  enabled: invalid\n  port: 5354\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.DNS.Enabled || cfg.DNS.Port != 5354 {
		t.Fatalf("config after wrong value type = enabled %t, port %d; want true, 5354", cfg.DNS.Enabled, cfg.DNS.Port)
	}
	if !hasWarning(cfg.Warnings(), p.ConfigFile, "dns.enabled") {
		t.Fatalf("warnings = %v, want the source and invalid key", cfg.Warnings())
	}
}

func hasWarning(warnings []string, source, key string) bool {
	for _, warning := range warnings {
		if strings.Contains(warning, source) && strings.Contains(warning, key) {
			return true
		}
	}
	return false
}

func TestLoadIgnoresMalformedAndOutOfScopeAreaDropIns(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: 6450\n  users:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	dir := filepath.Join(p.Config, "yaml.d")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("create yaml.d: %v", err)
	}
	good := filepath.Join(dir, "05-good.yml")
	if err := os.WriteFile(good, []byte("dns:\n  port: 5355\n"), 0o600); err != nil {
		t.Fatalf("write valid drop-in: %v", err)
	}
	malformed := filepath.Join(dir, "10-malformed.yml")
	if err := os.WriteFile(malformed, []byte("server:\n  users: [unterminated\n"), 0o600); err != nil {
		t.Fatalf("write malformed drop-in: %v", err)
	}
	hidden := filepath.Join(dir, ".hidden.yml")
	if err := os.WriteFile(hidden, []byte("server:\n  port: 6451\n"), 0o600); err != nil {
		t.Fatalf("write hidden drop-in: %v", err)
	}
	backup := filepath.Join(dir, "20-backup.yml.bak")
	if err := os.WriteFile(backup, []byte("server:\n  port: 6452\n"), 0o600); err != nil {
		t.Fatalf("write backup: %v", err)
	}
	external := filepath.Join(p.Config, "outside.yml")
	if err := os.WriteFile(external, []byte("server:\n  port: 6453\n"), 0o600); err != nil {
		t.Fatalf("write external YAML: %v", err)
	}
	if err := os.Symlink(external, filepath.Join(dir, "30-external.yml")); err != nil {
		t.Fatalf("create external symlink: %v", err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 6450 || !cfg.Server.Users.Enabled {
		t.Fatalf("config after ignored drop-ins = port %d, users enabled %t; want 6450, true", cfg.Server.Port, cfg.Server.Users.Enabled)
	}
	if cfg.DNS.Port != 5355 {
		t.Fatalf("DNS port after malformed later drop-in = %d, want earlier valid value 5355", cfg.DNS.Port)
	}
	if len(cfg.Warnings()) == 0 {
		t.Fatal("expected warnings for malformed YAML and an external symlink")
	}
}

func TestLoadMigratesLegacyTopLevelTorConfig(t *testing.T) {
	p := testPaths(t)
	legacy := "tor:\n  enabled: false\n  binary: /custom/tor\n  expose: true\n  onion_address: stale.onion\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("writing legacy server.yml: %v", err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Tor.Enabled || cfg.Server.Tor.Binary != "/custom/tor" || !cfg.Server.Tor.Expose {
		t.Errorf("migrated server.tor = %#v, want disabled with binary and expose preserved", cfg.Server.Tor)
	}
	if cfg.Server.Tor.OnionAddress != "" {
		t.Errorf("runtime onion address = %q, want empty after config migration", cfg.Server.Tor.OnionAddress)
	}
	contents, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("reading migrated server.yml: %v", err)
	}
	if !strings.Contains(string(contents), "server:\n    tor:") || strings.Contains(string(contents), "onion_address:") {
		t.Errorf("migrated server.yml is not canonical:\n%s", contents)
	}
}

func TestLoadMigratesTopLevelI2PConfig(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  port: 6450\ni2p:\n  enabled: true\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("writing server.yml: %v", err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Server.I2P.Enabled {
		t.Fatalf("migrated server.i2p = %+v, want enabled", cfg.Server.I2P)
	}
	contents, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("reading migrated server.yml: %v", err)
	}
	if !strings.Contains(string(contents), "\n    i2p:") || strings.Contains(string(contents), "\ni2p:") {
		t.Fatalf("migrated server.yml is not canonical:\n%s", contents)
	}
}

func TestLoadKeepsExistingValues(t *testing.T) {
	p := testPaths(t)
	body := "server:\n  listen: 127.0.0.1\n  port: 8053\n  baseurl: /redxt/\n"
	if err := os.WriteFile(p.ConfigFile, []byte(body), 0o640); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Listen != "127.0.0.1" {
		t.Fatalf("listen = %q, want 127.0.0.1", cfg.Server.Listen)
	}
	if cfg.Server.Port != 8053 {
		t.Fatalf("port = %d, want 8053", cfg.Server.Port)
	}
	if cfg.Server.BaseURL != "/redxt" {
		t.Fatalf("base_url = %q, want the normalized /redxt", cfg.Server.BaseURL)
	}
	if cfg.Logs.Level != DefaultConfig().Logs.Level {
		t.Fatalf("an unset key did not fall back to its default: %q", cfg.Logs.Level)
	}
}

func TestLoadRepairsInvalidValuesWithoutFailing(t *testing.T) {
	p := testPaths(t)
	body := "server:\n  logs:\n    level: chatty\n  database:\n    type: oracle\n"
	if err := os.WriteFile(p.ConfigFile, []byte(body), 0o640); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load must never fail on an invalid setting: %v", err)
	}
	if len(cfg.Warnings()) < 2 {
		t.Fatalf("warnings = %v, want one per invalid setting", cfg.Warnings())
	}
	if cfg.Logs.Level != DefaultConfig().Logs.Level || cfg.Server.Database.Type != DefaultConfig().Server.Database.Type {
		t.Fatalf("invalid values did not fall back: logs.level=%q database.driver=%q", cfg.Logs.Level, cfg.Server.Database.Type)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(saved), "chatty") || !strings.Contains(string(saved), "oracle") {
		t.Fatalf("invalid values should remain in their source while falling back at runtime:\n%s", saved)
	}
}

func TestLoadIgnoresMalformedYAMLAndUsesDefaults(t *testing.T) {
	p := testPaths(t)
	malformed := []byte("server:\n  listen: [unterminated\n")
	if err := os.WriteFile(p.ConfigFile, malformed, 0o640); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.ApplicationName != DefaultApplicationName {
		t.Fatalf("application_name = %q, want default %q", cfg.Server.ApplicationName, DefaultApplicationName)
	}
	foundParseWarning := false
	for _, warning := range cfg.Warnings() {
		if strings.Contains(warning, p.ConfigFile) && strings.Contains(warning, "unparseable") {
			foundParseWarning = true
		}
	}
	if !foundParseWarning {
		t.Fatalf("warnings = %v, want a parse warning naming %s", cfg.Warnings(), p.ConfigFile)
	}
	got, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read malformed file after Load: %v", err)
	}
	if string(got) != string(malformed) {
		t.Fatalf("Load rewrote ignored malformed config: %q", got)
	}
	info, err := os.Stat(p.ConfigFile)
	if err != nil {
		t.Fatalf("stat secured malformed config: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("malformed server.yml mode = %o, want 600", info.Mode().Perm())
	}
}

func TestLoadMigratesLegacyYAML(t *testing.T) {
	p := testPaths(t)
	legacy := filepath.Join(p.Config, "server.yaml")
	if err := os.WriteFile(legacy, []byte("server:\n  port: 9153\n"), 0o640); err != nil {
		t.Fatalf("seed legacy config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 9153 {
		t.Fatalf("port = %d, want the migrated 9153", cfg.Server.Port)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("legacy server.yaml was left in place after migration")
	}
	if _, err := os.Stat(p.ConfigFile); err != nil {
		t.Fatalf("server.yml missing after migration: %v", err)
	}
}

func TestLoadMigratesLegacyCSRFPath(t *testing.T) {
	p := testPaths(t)
	legacy := []byte("server:\n  web:\n    csrf:\n      enabled: false\n      secure: true\n      exempt_paths: [/hooks]\n")
	if err := os.WriteFile(p.ConfigFile, legacy, 0o600); err != nil {
		t.Fatalf("seed legacy CSRF config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.CSRF.Enabled || cfg.Server.CSRF.Secure != "true" || !reflect.DeepEqual(cfg.Server.CSRF.ExemptPaths, []string{"/hooks"}) {
		t.Fatalf("migrated CSRF config = %+v", cfg.Server.CSRF)
	}
	webData, err := os.ReadFile(p.ConfigFile)
	if err != nil || !bytes.Contains(webData, []byte("csrf:")) {
		t.Fatalf("server.yml did not retain the migrated server.csrf setting: %s (err %v)", webData, err)
	}
	backup, err := os.ReadFile(p.ConfigFile + ".bak")
	if err != nil || !bytes.Equal(backup, legacy) {
		t.Fatalf("server.yml.bak = %q, err %v; want byte-for-byte legacy config", backup, err)
	}
	info, err := os.Stat(p.ConfigFile + ".bak")
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("server.yml.bak mode = %v, err %v; want 0600", info, err)
	}
}

func TestLoadMigratesLegacyDropInWithBackup(t *testing.T) {
	p := testPaths(t)
	dir := filepath.Join(p.Config, "server.d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("create server.d: %v", err)
	}
	legacy := []byte("server:\n  web:\n    hsts:\n      max_age: 4321\n")
	path := filepath.Join(dir, "10-legacy.yml")
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatalf("seed legacy drop-in: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Web.HSTS.MaxAge != 4321 {
		t.Fatalf("loaded HSTS max age = %d, want 4321", cfg.Web.HSTS.MaxAge)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || !bytes.Equal(backup, legacy) {
		t.Fatalf("drop-in backup = %q, err %v; want byte-for-byte legacy config", backup, err)
	}
	updated, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(updated, []byte("max_age_seconds: 4321")) {
		t.Fatalf("legacy drop-in was not rewritten in place: %s (err %v)", updated, err)
	}
}

func TestLoadMigratesLegacyServerWebIntoRootWeb(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  web:\n    cors: https://legacy.example\n    hsts:\n      max_age: 1234\nweb:\n  cors: https://canonical.example\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("seed legacy web config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Web.CORS != "https://canonical.example" || cfg.Web.HSTS.MaxAge != 1234 {
		t.Fatalf("web settings = %+v, want canonical CORS and migrated HSTS", cfg.Web)
	}
	serverYAML, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverYAML), "server:\n    web:") || !strings.Contains(string(serverYAML), "\nweb:") {
		t.Fatalf("server.yml did not preserve the migrated root web settings in place:\n%s", serverYAML)
	}
	if !strings.Contains(string(serverYAML), "https://canonical.example") || !strings.Contains(string(serverYAML), "max_age_seconds: 1234") {
		t.Fatalf("server.yml omitted migrated root web settings: %s", serverYAML)
	}
}

func TestLoadMigratesLegacyRateLimitToCanonicalLimit(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  rate_limit:\n    read:\n      requests: 77\n      window: 30s\n    write:\n      requests: 12\n      window: 2m\n    auth:\n      login:\n        requests: 9\n        window: 5m\n      password_reset:\n        requests: 2\n        window: 1h\n    global_burst: 250\nlimit:\n  read:\n    requests: 99\n    window: 45\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("seed legacy rate limit config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.RateLimit.Read.Requests != 99 || time.Duration(cfg.Server.RateLimit.Read.Window) != 45*time.Second {
		t.Fatalf("read limit = %+v, want canonical value 99/45s", cfg.Server.RateLimit.Read)
	}
	if cfg.Server.RateLimit.Write.Requests != 12 || time.Duration(cfg.Server.RateLimit.Write.Window) != 2*time.Minute || cfg.Server.RateLimit.Auth.Login.Requests != 9 || time.Duration(cfg.Server.RateLimit.Auth.Login.Window) != 5*time.Minute || cfg.Server.RateLimit.GlobalBurst != 250 {
		t.Fatalf("migrated rate limits = %+v", cfg.Server.RateLimit)
	}
	backup, err := os.ReadFile(p.ConfigFile + ".bak")
	if err != nil || string(backup) != legacy {
		t.Fatalf("migration backup = %q, err %v", backup, err)
	}
	current, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	if strings.Contains(string(current), "rate_limit:") || !strings.Contains(string(current), "auth_failures:") || !strings.Contains(string(current), "window: 45") {
		t.Fatalf("config was not migrated to limit.* with canonical precedence:\n%s", current)
	}
}

func TestLoadMigratesLegacyRequestLimitsToCanonicalLimit(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  limits:\n    max_body_size: 2MB\n    read_timeout: 45s\n    write_timeout: 55s\n    idle_timeout: 90s\nlimit:\n  max_body_size: 4MB\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("seed legacy request limits: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Limit.MaxBodySize.Bytes() != 4<<20 || cfg.Limit.ReadTimeout != Duration(45*time.Second) || cfg.Limit.WriteTimeout != Duration(55*time.Second) || cfg.Limit.IdleTimeout != Duration(90*time.Second) {
		t.Fatalf("migrated request limits = %+v", cfg.Limit)
	}
	current, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	if strings.Contains(string(current), "server:\n    limits:") || !strings.Contains(string(current), "read_timeout: 45s") || !strings.Contains(string(current), "max_body_size: 4MB") {
		t.Fatalf("request limits were not migrated with canonical precedence:\n%s", current)
	}
}

func TestLoadPreservesConflictingLegacyLimitAliasesAndUsesDefault(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  rate_limit:\n    read:\n      requests: 77\n      window: 30s\n    write:\n      requests: 12\n  limits:\n    read:\n      requests: 77\n      window: 45\n    read_timeout: 45s\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("seed conflicting legacy limits: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defaults := DefaultConfig()
	if !cfg.ConfigConflict() {
		t.Fatal("conflicting legacy limit aliases did not mark config health")
	}
	if cfg.Limit.Read.Requests != 77 || cfg.Limit.Read.Window != defaults.Limit.Read.Window {
		t.Fatalf("conflicting read limit = %+v, want migrated requests and default window %d", cfg.Limit.Read, defaults.Limit.Read.Window)
	}
	if cfg.Limit.Write.Requests != 12 || cfg.Limit.ReadTimeout != Duration(45*time.Second) {
		t.Fatalf("nonconflicting legacy values were not migrated: %+v", cfg.Limit)
	}
	warnings := strings.Join(cfg.Warnings(), "\n")
	for _, key := range []string{"server.rate_limit.read.window", "server.limits.read.window"} {
		if !strings.Contains(warnings, key) {
			t.Errorf("conflict warning omits %q: %s", key, warnings)
		}
	}
	backup, err := os.ReadFile(p.ConfigFile + ".bak")
	if err != nil || string(backup) != legacy {
		t.Fatalf("migration backup = %q, err %v", backup, err)
	}
	current, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	for _, value := range []string{"rate_limit:", "limits:", "window: 30s", "window: 45"} {
		if !strings.Contains(string(current), value) {
			t.Errorf("persisted config omitted conflicting alias value %q:\n%s", value, current)
		}
	}
}

func TestLoadPreservesConflictingDNSProviderAliasesAndUsesDefault(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  ssl:\n    dns01:\n      provider: route53\n    letsencrypt:\n      provider: cloudflare\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("seed conflicting DNS provider aliases: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.ConfigConflict() || cfg.Server.SSL.LetsEncrypt.DNSProvider != DefaultConfig().Server.SSL.LetsEncrypt.DNSProvider {
		t.Fatalf("DNS provider conflict = %t, provider %q; want degraded config and built-in default %q", cfg.ConfigConflict(), cfg.Server.SSL.LetsEncrypt.DNSProvider, DefaultConfig().Server.SSL.LetsEncrypt.DNSProvider)
	}
	warnings := strings.Join(cfg.Warnings(), "\n")
	for _, key := range []string{"server.ssl.dns01.provider", "server.ssl.letsencrypt.provider"} {
		if !strings.Contains(warnings, key) {
			t.Errorf("conflict warning omits %q: %s", key, warnings)
		}
	}
	current, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	for _, value := range []string{"provider: route53", "provider: cloudflare"} {
		if !strings.Contains(string(current), value) {
			t.Errorf("persisted config omitted conflicting provider value %q:\n%s", value, current)
		}
	}
}

func TestEqualLegacyDNSProviderAliasesMigrateOnce(t *testing.T) {
	legacy := []byte("server:\n  ssl:\n    dns01:\n      provider: route53\n    letsencrypt:\n      provider: route53\n")
	migrated, changed, err := migrateLegacyConfigYAML(legacy)
	if err != nil || !changed {
		t.Fatalf("migrateLegacyConfigYAML() changed = %t, err = %v", changed, err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("decode migrated config: %v", err)
	}
	server := document["server"].(map[string]any)
	ssl := server["ssl"].(map[string]any)
	letsencrypt := ssl["letsencrypt"].(map[string]any)
	if letsencrypt["dns_provider"] != "route53" {
		t.Fatalf("dns_provider = %v, want route53", letsencrypt["dns_provider"])
	}
	if _, exists := ssl["dns01"]; exists {
		t.Fatalf("legacy dns01 alias remains after equal migration: %#v", ssl["dns01"])
	}
	if _, exists := letsencrypt["provider"]; exists {
		t.Fatalf("legacy letsencrypt.provider alias remains after equal migration: %#v", letsencrypt["provider"])
	}
}

func TestLegacyServerMetricsMoveToTopLevelMetrics(t *testing.T) {
	legacy := []byte("server:\n  metrics:\n    enabled: false\n    root:\n      enabled: false\n    auth:\n      allow_unauthenticated: true\n      tokens:\n        prometheus: prom-secret\n        grafana: graf-secret\n        loki: loki-secret\n    include_system: false\nmetrics:\n  loki:\n    url: https://logs.example.test/loki/api/v1/push\n")
	migrated, changed, err := migrateLegacyConfigYAML(legacy)
	if err != nil || !changed {
		t.Fatalf("migrateLegacyConfigYAML() changed = %t, err = %v", changed, err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("decode migrated config: %v", err)
	}
	server := document["server"].(map[string]any)
	if _, exists := server["metrics"]; exists {
		t.Fatalf("legacy server.metrics remains: %#v", server["metrics"])
	}
	metrics := document["metrics"].(map[string]any)
	if metrics["enabled"] != false || metrics["allow_unauthenticated"] != true || metrics["include_system"] != false {
		t.Fatalf("top-level metrics values = %#v", metrics)
	}
	prometheus := metrics["prometheus"].(map[string]any)
	grafana := metrics["grafana"].(map[string]any)
	loki := metrics["loki"].(map[string]any)
	tokens := loki["token"].(map[string]any)
	if prometheus["token"] != "prom-secret" || grafana["token"] != "graf-secret" || tokens["pull"] != "loki-secret" || loki["url"] != "https://logs.example.test/loki/api/v1/push" {
		t.Fatalf("migrated token and Loki settings = %#v", metrics)
	}
}

func TestRemoteLokiCredentialsArePersistedOnlyAsSecrets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Metrics.Loki.Token.Push = "push-token-value"
	cfg.Metrics.Loki.Token.Pull = "pull-token-value"
	cfg.Metrics.Loki.Username = "basic-user"
	cfg.Metrics.Loki.Password = "basic-password"
	secrets := persistableSecretValues(cfg)
	paths := make(map[string]any, len(secrets))
	for _, secret := range secrets {
		paths[strings.Join(secret.path, ".")] = secret.value
	}
	for key, want := range map[string]any{
		"metrics.loki.token.push": "push-token-value",
		"metrics.loki.token.pull": "pull-token-value",
		"metrics.loki.username":   "basic-user",
		"metrics.loki.password":   "basic-password",
	} {
		if paths[key] != want {
			t.Errorf("persisted secret %s = %v, want %v", key, paths[key], want)
		}
	}
	encoded, err := yaml.Marshal(serverConfigWithoutSecrets(cfg))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"push-token-value", "pull-token-value", "basic-user", "basic-password"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("server.yml contains Loki secret %q", secret)
		}
	}
}

func TestLegacyLogsLokiSettingsMoveToMetricsLoki(t *testing.T) {
	legacy := []byte("logs:\n  loki:\n    enabled: true\n    push_url: https://logs.example.test/loki/api/v1/push\n    tenant_id: team-a\n    auth_bearer_token: push-secret\n")
	migrated, changed, err := migrateLegacyConfigYAML(legacy)
	if err != nil || !changed {
		t.Fatalf("migrateLegacyConfigYAML() changed = %t, err = %v", changed, err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(migrated, &document); err != nil {
		t.Fatalf("decode migrated config: %v", err)
	}
	if _, exists := document["logs"]; exists {
		t.Fatalf("legacy logs block remains: %#v", document["logs"])
	}
	loki := document["metrics"].(map[string]any)["loki"].(map[string]any)
	if loki["enabled"] != true || loki["url"] != "https://logs.example.test/loki/api/v1/push" || loki["tenant"] != "team-a" || loki["token"].(map[string]any)["push"] != "push-secret" {
		t.Fatalf("migrated Loki settings = %#v", loki)
	}
}

func TestLoadMigratesEqualLegacyLimitAliasesOnce(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  rate_limit:\n    read:\n      requests: 77\n      window: 30s\n  limits:\n    read:\n      requests: 77\n      window: 30\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("seed equal legacy limit aliases: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ConfigConflict() || cfg.Limit.Read.Requests != 77 || cfg.Limit.Read.Window != 30 {
		t.Fatalf("migrated equal aliases = %+v, conflict %t; want 77 requests, 30 seconds, no conflict", cfg.Limit.Read, cfg.ConfigConflict())
	}
	current, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	if strings.Contains(string(current), "rate_limit:") || strings.Contains(string(current), "limits:") || !strings.Contains(string(current), "window: 30") {
		t.Fatalf("equal aliases were not migrated once:\n%s", current)
	}
}

func TestDropInAliasConflictResetsEarlierCanonicalValueToDefault(t *testing.T) {
	p := testPaths(t)
	base := "limit:\n  read:\n    requests: 99\n    window: 900\n"
	if err := os.WriteFile(p.ConfigFile, []byte(base), 0o600); err != nil {
		t.Fatalf("seed canonical config: %v", err)
	}
	dropInDir := filepath.Join(p.Config, "server.d")
	if err := os.Mkdir(dropInDir, 0o700); err != nil {
		t.Fatalf("create server.d: %v", err)
	}
	dropIn := "server:\n  rate_limit:\n    read:\n      requests: 77\n      window: 30s\n  limits:\n    read:\n      requests: 77\n      window: 45\n"
	if err := os.WriteFile(filepath.Join(dropInDir, "limits.yml"), []byte(dropIn), 0o600); err != nil {
		t.Fatalf("seed conflicting drop-in: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defaults := DefaultConfig()
	if !cfg.ConfigConflict() || cfg.Limit.Read.Requests != 77 || cfg.Limit.Read.Window != defaults.Limit.Read.Window {
		t.Fatalf("drop-in conflict result = %+v, conflict %t; want 77 requests and default window %d", cfg.Limit.Read, cfg.ConfigConflict(), defaults.Limit.Read.Window)
	}
}

func TestLoadMigratesLegacySecurityHSTS(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  security:\n    hsts:\n      enabled: false\n      max_age: 86400\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy security config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Web.HSTS.Enabled || cfg.Web.HSTS.MaxAge != 86400 {
		t.Fatalf("migrated HSTS = %+v", cfg.Web.HSTS)
	}
	webYAML, err := os.ReadFile(p.ConfigFile)
	if err != nil || !strings.Contains(string(webYAML), "max_age_seconds: 86400") || strings.Contains(string(webYAML), "security:\n    hsts:") {
		t.Fatalf("server.yml = %s, err %v; want in-place HSTS migration", webYAML, err)
	}
}

func TestLoadMigratesLegacySecurityHeadersHSTSOnly(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  security_headers:\n    hsts: false\n    hsts_max_age: 86400\n    x_frame_options: ALLOW\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy security headers: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Web.HSTS.Enabled || cfg.Web.HSTS.MaxAge != 86400 {
		t.Fatalf("migrated HSTS = %+v", cfg.Web.HSTS)
	}
	webYAML, err := os.ReadFile(p.ConfigFile)
	if err != nil || !strings.Contains(string(webYAML), "max_age_seconds: 86400") || strings.Contains(string(webYAML), "x_frame_options") {
		t.Fatalf("server.yml = %s, err %v; want only migrated HSTS fields", webYAML, err)
	}
}

func TestLoadMigratesLegacyAdminContactAndPath(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  admin:\n    email: old-admin@example.test\n    path: old-control\n    password: discarded\n    token: discarded-token\n  admin_path: control\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy admin config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Contact.Admin.Email != "old-admin@example.test" || cfg.Server.AdminPath != "control" {
		t.Fatalf("migrated contact/path = %q / %q", cfg.Server.Contact.Admin.Email, cfg.Server.AdminPath)
	}
	contactYAML, err := os.ReadFile(p.ConfigFile)
	if err != nil || !strings.Contains(string(contactYAML), "old-admin@example.test") {
		t.Fatalf("server.yml = %s, err %v; want migrated admin email", contactYAML, err)
	}
	if strings.Contains(string(contactYAML), "discarded") {
		t.Fatalf("legacy admin credentials were retained:\n%s", contactYAML)
	}
}

func TestLoadMigratesLegacyLoggingScheduleAndDatabase(t *testing.T) {
	p := testPaths(t)
	legacy := "server:\n  logging:\n    level: warn\n    access_format: legacy-format\n  logs:\n    level: error\n    access:\n      format: json\n  schedule:\n    timezone: Europe/London\n    geoip_update: weekly\n  scheduler:\n    enabled: true\n    tasks:\n      backup_daily:\n        enabled: true\n        schedule: '@daily'\n        retention:\n          max_backups: 2\ndatabase:\n  type: postgres\n  primary:\n    host: db.example.test\n    port: 5432\n    name: redxt\n    user: redxt\n"
	if err := os.WriteFile(p.ConfigFile, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Logs.Level != "error" || cfg.Logs.Access.Format != "json" {
		contents, _ := os.ReadFile(p.ConfigFile)
		t.Fatalf("migrated log settings did not win: %+v; server.yml: %s", cfg.Logs, contents)
	}
	if cfg.Server.Scheduler.Timezone != "Europe/London" {
		t.Fatalf("scheduler timezone = %q, want migrated value", cfg.Server.Scheduler.Timezone)
	}
	if task := cfg.Server.Scheduler.Tasks["geoip_update"]; task.Schedule != "0 3 * * 0" {
		t.Fatalf("bare legacy schedule value survived migration: %+v", task)
	}
	if task := cfg.Server.Scheduler.Tasks["public_ip_refresh"]; !task.Enabled || task.Schedule != "@every 12h" {
		t.Fatalf("public IP refresh defaults = %+v, want enabled every 12h", task)
	}
	backupTask := cfg.Server.Scheduler.Tasks["backup_daily"]
	if !backupTask.Enabled || backupTask.Schedule != "@daily" {
		t.Fatalf("scheduler task settings = %+v, want migrated task keys", backupTask)
	}
	database := cfg.Server.Database
	if database.Type != "postgres" || database.Host != "db.example.test" || database.Port != 5432 || database.Name != "redxt" || database.User != "redxt" {
		t.Fatalf("migrated database = %+v", database)
	}
	serverYAML, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read migrated server.yml: %v", err)
	}
	for _, legacyKey := range []string{"logging:", "\n  schedule:\n", "\ndatabase:\n", "retention:", "geoip_update: weekly", "scheduler:\n    enabled: true"} {
		if strings.Contains(string(serverYAML), legacyKey) {
			t.Errorf("server.yml retained legacy key %q:\n%s", legacyKey, serverYAML)
		}
	}
}

func TestLoadAcceptsDualPortConfig(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: \"8090,8443\"\n  ssl:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatalf("write dual-port config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 8090 || cfg.Server.SSL.Port != 8443 {
		t.Fatalf("ports = HTTP %d, HTTPS %d; want 8090, 8443", cfg.Server.Port, cfg.Server.SSL.Port)
	}
	if cfg.HTTPPort() != 8090 || cfg.HTTPSPort() != 8443 {
		t.Fatalf("listener ports = HTTP %d, HTTPS %d; want 8090, 8443", cfg.HTTPPort(), cfg.HTTPSPort())
	}
}

func TestLoadMigratesLegacyHTTPSPort(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: 8090\n  https_port: 8443\n  ssl:\n    enabled: true\n"), 0o600); err != nil {
		t.Fatalf("write legacy port config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 8090 || cfg.Server.SSL.Port != 8443 {
		t.Fatalf("ports = HTTP %d, HTTPS %d; want 8090, 8443", cfg.Server.Port, cfg.Server.SSL.Port)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	if strings.Contains(string(saved), "https_port") {
		t.Fatalf("legacy https_port remained in server.yml:\n%s", saved)
	}
}

func TestLoadPrefersExistingYmlOverLegacyYaml(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: 111\n"), 0o640); err != nil {
		t.Fatalf("seed yml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(p.Config, "server.yaml"), []byte("server:\n  port: 222\n"), 0o640); err != nil {
		t.Fatalf("seed yaml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 111 {
		t.Fatalf("port = %d, want 111 from the existing server.yml", cfg.Server.Port)
	}
}

func TestApplyInitEnvSeedsOnlyFirstRunSettings(t *testing.T) {
	t.Setenv("APPLICATION_NAME", "seeded")
	t.Setenv("DATABASE_DRIVER", "mariadb")
	t.Setenv("SMTP_HOST", "mail.example.test")

	fresh := DefaultConfig()
	fresh.applyInitEnv(true)
	if fresh.Server.ApplicationName != "seeded" {
		t.Fatalf("application_name = %q, want seeded", fresh.Server.ApplicationName)
	}
	if fresh.Server.Database.Type != "mysql" || fresh.Server.Notifications.Email.SMTP.Host != "mail.example.test" {
		t.Fatalf("first-run environment was not seeded: db=%q smtp=%q", fresh.Server.Database.Type, fresh.Server.Notifications.Email.SMTP.Host)
	}

	existing := DefaultConfig()
	existing.applyInitEnv(false)
	if existing.Server.ApplicationName != DefaultApplicationName || existing.Server.Database.Type != "sqlite" || existing.Server.Notifications.Email.SMTP.Host != "" {
		t.Fatalf("init-only environment changed a later run: %+v", existing.Server)
	}
}

func TestSeparateDatabaseEnvironmentSeedsFirstRunFields(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "DATABASE_DRIVER", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DB_TOKEN"} {
		t.Setenv(name, "")
	}
	t.Setenv("DB_TYPE", "PostgreSQL")
	t.Setenv("DB_HOST", "db.example.test")
	t.Setenv("DB_PORT", "5544")
	t.Setenv("DB_NAME", "redxt")
	t.Setenv("DB_USER", "redxt-user")
	t.Setenv("DB_PASSWORD", "typed database password")
	t.Setenv("DATABASE_DRIVER", "mysql")

	c := DefaultConfig()
	c.applyInitEnv(true)
	db := c.Server.Database
	if db.Type != "postgres" || db.Host != "db.example.test" || db.Port != 5544 || db.Name != "redxt" || db.User != "redxt-user" || db.Password != "typed database password" {
		t.Fatalf("separate DB environment = %+v", db)
	}
	if len(c.Warnings()) != 1 || !strings.Contains(c.Warnings()[0], "DB_TYPE and DATABASE_DRIVER differ") {
		t.Fatalf("warnings = %v, want one DB_TYPE precedence warning", c.Warnings())
	}
	existing := DefaultConfig()
	existing.applyInitEnv(false)
	if existing.Server.Database.Type != "sqlite" || existing.Server.Database.Host != "" || existing.Server.Database.Password != "" {
		t.Fatalf("DB environment changed a later run: %+v", existing.Server.Database)
	}
}

func TestDatabaseTokenEnvironmentIsLibSQLOnlyAndSecret(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DATABASE_DRIVER", "")
	t.Setenv("DB_TYPE", "libsql")
	t.Setenv("DB_HOST", "db.example.test")
	t.Setenv("DB_TOKEN", "private-libsql-token")
	c := DefaultConfig()
	c.applyInitEnv(true)
	if c.Server.Database.Type != "libsql" || c.Server.Database.Token != "private-libsql-token" {
		t.Fatalf("libSQL database environment = %+v", c.Server.Database)
	}

	t.Setenv("DB_TYPE", "postgres")
	c = DefaultConfig()
	c.applyInitEnv(true)
	if c.Server.Database.Token != "" || len(c.Warnings()) != 1 || !strings.Contains(c.Warnings()[0], "DB_TOKEN") {
		t.Fatalf("non-libSQL DB_TOKEN was not ignored safely: token=%q warnings=%v", c.Server.Database.Token, c.Warnings())
	}

	p := testPaths(t)
	t.Setenv("DB_TYPE", "libsql")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	server, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.Token != "private-libsql-token" || strings.Contains(string(server), "private-libsql-token") || !strings.Contains(string(secrets), "private-libsql-token") {
		t.Fatal("DB_TOKEN was not kept only in secrets.yml")
	}
}

func TestDatabaseURLEnvironmentWinsOverSeparateFields(t *testing.T) {
	for _, name := range []string{"DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DATABASE_DRIVER"} {
		t.Setenv(name, "ignored-"+name)
	}
	t.Setenv("DATABASE_URL", "postgres://db.example.test/redxt")
	c := DefaultConfig()
	c.applyInitEnv(true)
	if c.Server.Database.URL != "postgres://db.example.test/redxt" || c.Server.Database.Type != "postgres" || c.Server.Database.Host != "" {
		t.Fatalf("DATABASE_URL did not take precedence: %+v", c.Server.Database)
	}
	if len(c.Warnings()) != 1 {
		t.Fatalf("warnings = %v, want one precedence warning", c.Warnings())
	}
	for _, name := range []string{"DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DATABASE_DRIVER"} {
		if !strings.Contains(c.Warnings()[0], name) {
			t.Errorf("precedence warning %q omits %s", c.Warnings()[0], name)
		}
	}
	if strings.Contains(c.Warnings()[0], "ignored-") {
		t.Fatalf("precedence warning exposed an environment value: %q", c.Warnings()[0])
	}
}

func TestDatabaseHostInfersSQLiteFileAndRequiresDriverForRemoteHost(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("DATABASE_DRIVER", "")
	t.Setenv("DB_TYPE", "")
	t.Setenv("DB_HOST", "/var/lib/redxt/server.db")
	c := DefaultConfig()
	c.applyInitEnv(true)
	c.Validate()
	if c.Server.Database.Type != "sqlite" || c.Server.Database.URL != "file:///var/lib/redxt/server.db" {
		t.Fatalf("SQLite file host = %+v", c.Server.Database)
	}

	t.Setenv("DB_HOST", "db.example.test")
	c = DefaultConfig()
	c.applyInitEnv(true)
	c.Validate()
	if c.Server.Database.Type != "invalid-url" || len(c.StartupErrors()) != 1 || !strings.Contains(c.StartupErrors()[0], "DB_TYPE") {
		t.Fatalf("remote host without DB_TYPE = %+v startup errors %v", c.Server.Database, c.StartupErrors())
	}
}

func TestDatabaseEnvironmentPasswordIsPersistedOnlyInSecrets(t *testing.T) {
	p := testPaths(t)
	for _, name := range []string{"DATABASE_URL", "DATABASE_DRIVER", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD"} {
		t.Setenv(name, "")
	}
	t.Setenv("DB_TYPE", "postgres")
	t.Setenv("DB_HOST", "db.example.test")
	t.Setenv("DB_PASSWORD", "private-db-password")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	server, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.Password != "private-db-password" || strings.Contains(string(server), "private-db-password") || !strings.Contains(string(secrets), "private-db-password") {
		t.Fatal("database password was not kept only in secrets.yml")
	}
}

func TestNativeDatabaseConnectionStringsAreParsedAndRedacted(t *testing.T) {
	tests := []struct {
		name, raw, driver, host, user, password, sslmode, redacted string
		port                                                       int
	}{
		{
			name: "PostgreSQL libpq", raw: "host=db.example port=5432 dbname=redxt user=root password='typed password' sslmode=require",
			driver: "postgres", host: "db.example", user: "root", password: "typed password", sslmode: "require", port: 5432,
			redacted: "host=db.example port=5432 dbname=redxt user=root password=******** sslmode=require",
		},
		{
			name: "SQL Server ADO.NET", raw: "Server=db.example,1433;Database=redxt;User Id=root;Password={typed;password};Encrypt=True;TrustServerCertificate=False",
			driver: "mssql", host: "db.example", user: "root", password: "typed;password", sslmode: "verify-full", port: 1433,
			redacted: "Server=db.example,1433;Database=redxt;User Id=root;Password=********;Encrypt=True;TrustServerCertificate=False",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Server.Database.URL = tt.raw
			cfg.Validate()
			db := cfg.Server.Database
			if db.Type != tt.driver || db.Host != tt.host || db.Port != tt.port || db.User != tt.user || db.Password != tt.password || db.SSLMode != tt.sslmode {
				t.Fatalf("parsed database = %+v", db)
			}
			if got := redactNativeDatabaseString(tt.raw); got != tt.redacted {
				t.Fatalf("redacted connection string = %q, want %q", got, tt.redacted)
			}
			if !databaseStringHasCredential(tt.raw) {
				t.Fatal("native password was not recognized as a secret")
			}
			encoded, err := yaml.Marshal(serverConfigWithoutSecrets(cfg))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), tt.password) {
				t.Fatalf("server configuration exposed native password: %s", encoded)
			}
		})
	}
}

func TestNativeLibPQMapsTLSFields(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Port = 8080
	cfg.Server.Database.URL = "host=db.example dbname=redxt sslmode=allow sslrootcert=ca.pem sslcert=client.pem sslkey=client.key"
	cfg.Validate()
	db := cfg.Server.Database
	if db.SSLMode != "prefer" || db.SSLCA != "ca.pem" || db.SSLCert != "client.pem" || db.SSLKey != "client.key" {
		t.Fatalf("native libpq TLS fields = mode %q CA %q cert %q key %q", db.SSLMode, db.SSLCA, db.SSLCert, db.SSLKey)
	}
}

func TestNativeDatabaseFormOverridesMismatchedDriverWithoutLoggingValues(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Port = 8080
	cfg.Server.Database.Type = "mysql"
	cfg.Server.Database.URL = "host=db.example dbname=redxt password=private-password"
	cfg.Validate()
	if cfg.Server.Database.Type != "postgres" {
		t.Fatalf("native driver selection = %q, warnings %v", cfg.Server.Database.Type, cfg.Warnings())
	}
	if len(cfg.Warnings()) != 1 || !strings.Contains(cfg.Warnings()[0], "native form selects") {
		t.Fatalf("native driver selection = %q, warnings %v", cfg.Server.Database.Type, cfg.Warnings())
	}
	if strings.Contains(cfg.Warnings()[0], "private-password") {
		t.Fatal("native driver warning exposed a credential")
	}
}

func TestNativeDatabaseEnvironmentPersistsOnlyInSecrets(t *testing.T) {
	p := testPaths(t)
	for _, name := range []string{"DATABASE_URL", "DATABASE_DRIVER", "DB_TYPE", "DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD"} {
		t.Setenv(name, "")
	}
	t.Setenv("DATABASE_URL", "host=db.example dbname=redxt user=root password='private native password'")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Database.Type != "postgres" || cfg.Server.Database.Password != "private native password" {
		t.Fatalf("native DATABASE_URL was not parsed: %+v", cfg.Server.Database)
	}
	server, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(server), "private native password") || !strings.Contains(string(secrets), "private native password") {
		t.Fatal("native database connection string was not stored only in secrets.yml")
	}
}

func TestUnsupportedDatabaseConnectionFormsDoNotFallBackToSQLite(t *testing.T) {
	for _, raw := range []string{"jdbc:postgresql://db.example/redxt", "host=db.example port=5432;database=redxt"} {
		cfg := DefaultConfig()
		cfg.Server.Database.URL = raw
		cfg.Validate()
		if cfg.Server.Database.Type != "invalid-url" {
			t.Errorf("database URL %q selected driver %q, want invalid-url", raw, cfg.Server.Database.Type)
		}
		for _, warning := range cfg.Warnings() {
			if strings.Contains(warning, raw) {
				t.Errorf("warning exposed rejected connection string: %q", warning)
			}
		}
	}
}

func TestApplyClusterEnvKeepsCredentialsTransient(t *testing.T) {
	key := strings.Repeat("k", 64)
	t.Setenv("CLUSTER_API_KEY", key)
	t.Setenv("CLUSTER_API_SERVER", "https://primary.example.test")
	c := DefaultConfig()
	c.applyClusterEnv()
	if c.ClusterAPIKey() != key || c.ClusterAPIServer() != "https://primary.example.test" {
		t.Fatalf("cluster environment was not loaded: key length=%d server=%q", len(c.ClusterAPIKey()), c.ClusterAPIServer())
	}
	encoded, err := yaml.Marshal(c.Server)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), key) || strings.Contains(string(encoded), "CLUSTER_API_KEY") || strings.Contains(string(encoded), "CLUSTER_API_SERVER") {
		t.Fatal("cluster automation credentials were included in server configuration")
	}
}

func TestApplyClusterEnvRejectsInvalidCredentialsWithoutLoggingValues(t *testing.T) {
	key := "short-secret-value"
	t.Setenv("CLUSTER_API_KEY", key)
	t.Setenv("CLUSTER_API_SERVER", "http://public.example.test")
	c := DefaultConfig()
	c.applyClusterEnv()
	if c.ClusterAPIKey() != "" || c.ClusterAPIServer() != "" {
		t.Fatal("invalid cluster environment was retained")
	}
	if len(c.StartupErrors()) != 2 {
		t.Fatalf("startup errors = %v, want invalid key and invalid server", c.StartupErrors())
	}
	for _, message := range c.StartupErrors() {
		if strings.Contains(message, key) || strings.Contains(message, "public.example.test") {
			t.Fatalf("startup error exposed a credential or target: %q", message)
		}
	}
}

func TestValidateClusterAPIServerHTTPPrivateTargets(t *testing.T) {
	tests := []struct {
		name        string
		url         string
		wantHTTP    bool
		wantInvalid bool
	}{
		{name: "loopback", url: "http://127.0.0.1:8443", wantHTTP: true},
		{name: "private IP", url: "http://10.1.2.3", wantHTTP: true},
		{name: "single label", url: "http://redxt-primary:8443", wantHTTP: true},
		{name: "public IP", url: "http://8.8.8.8", wantInvalid: true},
		{name: "public DNS", url: "http://example.com", wantInvalid: true},
		{name: "public HTTPS", url: "https://primary.example.test"},
		{name: "path", url: "https://primary.example.test/path", wantInvalid: true},
		{name: "userinfo", url: "https://user:secret@primary.example.test", wantInvalid: true},
		{name: "query", url: "https://primary.example.test?token=x", wantInvalid: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allowed, err := validateClusterAPIServer(tt.url)
			if (err != nil) != tt.wantInvalid {
				t.Fatalf("validateClusterAPIServer() error = %v, want invalid %v", err, tt.wantInvalid)
			}
			if allowed != tt.wantHTTP {
				t.Fatalf("validateClusterAPIServer() HTTP allowance = %v, want %v (err %v)", allowed, tt.wantHTTP, err)
			}
		})
	}
}

func TestApplyInitEnvWarnsOnBadSMTPPort(t *testing.T) {
	t.Setenv("SMTP_PORT", "not-a-port")
	c := DefaultConfig()
	c.applyInitEnv(true)
	if c.Server.Notifications.Email.SMTP.Port != DefaultConfig().Server.Notifications.Email.SMTP.Port {
		t.Fatalf("SMTP port = %d, want the default", c.Server.Notifications.Email.SMTP.Port)
	}
	if len(c.Warnings()) == 0 {
		t.Fatal("an unparseable SMTP_PORT produced no warning")
	}
}

func TestInitOnlyEnvDoesNotChangeSavedSettings(t *testing.T) {
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DATABASE_URL", "postgres://override.example/db")
	t.Setenv("I2P_ENABLED", "true")
	c := DefaultConfig()
	c.Server.Database.URL = "libsql://saved.example/db"
	c.Server.Database.Type = "libsql"
	c.applyInitEnv(false)
	if c.Server.Database.URL != "libsql://saved.example/db" || c.Server.Database.Type != "libsql" || c.Server.I2P.Enabled != DefaultConfig().Server.I2P.Enabled {
		t.Fatalf("environment replaced saved settings: %+v", c.Server)
	}
}

func TestLoadSeedsAndPersistsSanitizedLibSQLDatabaseURL(t *testing.T) {
	p := testPaths(t)
	t.Setenv("DATABASE_URL", "libsql://db.example/redxt?authToken=secret-token")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Database.Type != "libsql" || cfg.Server.Database.URL != "libsql://db.example/redxt" || cfg.Server.Database.Token != "secret-token" {
		t.Fatalf("database settings = driver %q URL %q token %q", cfg.Server.Database.Type, cfg.Server.Database.URL, cfg.Server.Database.Token)
	}
	for _, warning := range cfg.Warnings() {
		if strings.Contains(warning, "secret-token") {
			t.Fatalf("warning leaked token: %q", warning)
		}
	}
	server, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if strings.Contains(string(server), "secret-token") || strings.Contains(string(server), "authToken") {
		t.Fatalf("server.yml retained the raw token URL: %s", server)
	}
	if !strings.Contains(string(secrets), "secret-token") || strings.Contains(string(secrets), "authToken") {
		t.Fatalf("secrets.yml did not store only the extracted token: %s", secrets)
	}
	t.Setenv("DATABASE_URL", "postgres://later.example/db")
	restarted, err := Load(p)
	if err != nil {
		t.Fatalf("Load after changing init-only DATABASE_URL: %v", err)
	}
	if restarted.Server.Database.URL != cfg.Server.Database.URL || restarted.Server.Database.Type != cfg.Server.Database.Type {
		t.Fatalf("restart applied init-only DATABASE_URL: before=%+v after=%+v", cfg.Server.Database, restarted.Server.Database)
	}
}

func TestSaveRemovesSanitizedDatabaseURLFromSecrets(t *testing.T) {
	p := testPaths(t)
	secretPath := filepath.Join(p.Config, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server:\n  database:\n    url: libsql://db.example/redxt?jwt=old-token\n"), 0o600); err != nil {
		t.Fatalf("write secrets.yml: %v", err)
	}
	cfg := DefaultConfig()
	cfg.path = p.ConfigFile
	cfg.secretsPath = secretPath
	cfg.Server.Database.URL = "libsql://db.example/redxt"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if strings.Contains(string(data), "old-token") || strings.Contains(string(data), "database:") {
		t.Fatalf("stale secret URL remains: %s", data)
	}
}

func TestAgentSigningKeyIsEncryptedInSecretsFile(t *testing.T) {
	p := testPaths(t)
	cfg := DefaultConfig()
	cfg.path = p.ConfigFile
	cfg.secretsPath = filepath.Join(p.Config, "secrets.yml")
	cfg.Server.Security.EncryptionKey = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
	cfg.Server.Security.EncryptionKeyVersion = 1
	cfg.Server.Agents.SigningKey = "private-ed25519-key"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(cfg.secretsPath)
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if strings.Contains(string(data), cfg.Server.Agents.SigningKey) || !strings.Contains(string(data), "enc:v1:") {
		t.Fatalf("signing key was not encrypted in secrets.yml: %s", data)
	}
	loaded, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Server.Agents.SigningKey != cfg.Server.Agents.SigningKey {
		t.Fatal("Load did not decrypt the agent signing key")
	}
}

func TestDefaultI2PEnabledDependsOnApplicationContainer(t *testing.T) {
	config := DefaultI2PConfig()
	if got, want := config.Enabled, paths.IsApplicationContainer(); got != want {
		t.Fatalf("DefaultI2PConfig().Enabled = %v, want container-derived value %v", got, want)
	}
	if config.SAMAddress != "" {
		t.Fatalf("DefaultI2PConfig().SAMAddress = %q, want empty until an external bridge is configured", config.SAMAddress)
	}
}

func TestDomain(t *testing.T) {
	t.Setenv("DOMAIN", "  dns.example.com  ")
	if got := Domain(); got != "dns.example.com" {
		t.Fatalf("Domain() = %q, want the trimmed value", got)
	}
}

func TestDomainNormalizesAndDeduplicatesEntries(t *testing.T) {
	t.Setenv("DOMAIN", "https://MyApp.com:8443/path,myapp.com.,ftp://invalid.example,api.example.com")
	if got, want := Domain(), "myapp.com,api.example.com"; got != want {
		t.Fatalf("Domain() = %q, want %q", got, want)
	}
}

func TestSaveDoesNotLeakOutsideItsPath(t *testing.T) {
	dir := t.TempDir()
	c := DefaultConfig()
	c.SetPath(filepath.Join(dir, "server.yml"))
	if err := c.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if got := c.Path(); got != filepath.Join(dir, "server.yml") {
		t.Fatalf("Path() = %q, want the path set for this config", got)
	}
}

func TestDNSCredentialsMoveToEncryptedSecretsAfterKeyProvisioning(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        CF_DNS_API_TOKEN: plaintext-provider-token\n"), 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Server.SSL.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"]; got != "plaintext-provider-token" {
		t.Fatalf("loaded DNS credential = %q, want the plaintext value in memory", got)
	}
	if _, err := os.Stat(filepath.Join(p.Config, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("secrets.yml exists before an encryption key is provisioned: %v", err)
	}

	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Server.Security.EncryptionKeyVersion = 1
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save after key provisioning: %v", err)
	}
	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !strings.Contains(string(secrets), "enc:v1:") || strings.Contains(string(secrets), "plaintext-provider-token") {
		t.Fatalf("DNS credential was not encrypted in secrets.yml:\n%s", secrets)
	}
	serverConfig, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverConfig), "dns_credentials") || strings.Contains(string(serverConfig), "plaintext-provider-token") {
		t.Fatalf("DNS credential leaked into server.yml:\n%s", serverConfig)
	}

	reloaded, err := Load(p)
	if err != nil {
		t.Fatalf("reload encrypted credentials: %v", err)
	}
	if got := reloaded.Server.SSL.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"]; got != "plaintext-provider-token" {
		t.Fatalf("reloaded DNS credential = %q, want decrypted value in memory", got)
	}
}

func TestDNSCredentialFilePathStaysInConfigWhileTSIGValuesEncrypt(t *testing.T) {
	p := testPaths(t)
	initial := "server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        DNSUPDATE_TSIG_FILE: /etc/certbot/dns.conf\n        DNSUPDATE_TSIG_KEY: acme.example.test.\n        DNSUPDATE_TSIG_SECRET: plaintext-secret\n        DNSUPDATE_TSIG_ALGORITHM: hmac-sha256.\n"
	if err := os.WriteFile(p.ConfigFile, []byte(initial), 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Server.Security.EncryptionKeyVersion = 1
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	serverConfig, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if !strings.Contains(string(serverConfig), "DNSUPDATE_TSIG_FILE: /etc/certbot/dns.conf") || strings.Contains(string(serverConfig), "plaintext-secret") {
		t.Fatalf("key file path was removed or TSIG secret leaked to server.yml:\n%s", serverConfig)
	}
	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if strings.Contains(string(secrets), "DNSUPDATE_TSIG_FILE") || strings.Contains(string(secrets), "/etc/certbot/dns.conf") || strings.Contains(string(secrets), "plaintext-secret") || !strings.Contains(string(secrets), "enc:v1:") {
		t.Fatalf("DNS file path or plaintext TSIG value was persisted incorrectly:\n%s", secrets)
	}
	reloaded, err := Load(p)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if got := reloaded.Server.SSL.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_FILE"]; got != "/etc/certbot/dns.conf" {
		t.Fatalf("reloaded key file path = %q", got)
	}
	if got := reloaded.Server.SSL.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_SECRET"]; got != "plaintext-secret" {
		t.Fatalf("reloaded TSIG secret = %q", got)
	}
}

func TestDNSCredentialFilePathDoesNotRequireEncryptionKey(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        DNSUPDATE_TSIG_FILE: /etc/certbot/dns.conf\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.dnsSecretsMigrationDeferred {
		t.Fatal("public key file path deferred config persistence without an encryption key")
	}
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save with only a key file path: %v", err)
	}
	if got := cfg.Server.SSL.LetsEncrypt.DNSCredentials["DNSUPDATE_TSIG_FILE"]; got != "/etc/certbot/dns.conf" {
		t.Fatalf("key file path = %q", got)
	}
}

func TestSaveRefusesPlaintextDNSCredentialsWithoutEncryptionKey(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SetPath(filepath.Join(t.TempDir(), "server.yml"))
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "do-not-write"}
	if err := cfg.Save(); err == nil {
		t.Fatal("Save accepted DNS credentials without an encryption key")
	}
}

func TestBackupPasswordIsEncryptedInSecretsAndDecryptedOnLoad(t *testing.T) {
	p := testPaths(t)
	cfg := DefaultConfig()
	cfg.SetPath(p.ConfigFile)
	cfg.Server.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Server.Security.EncryptionKeyVersion = 1
	cfg.Server.Backup.Encryption.Password = "backup-password-value"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !strings.Contains(string(secrets), "enc:v1:") || strings.Contains(string(secrets), "backup-password-value") {
		t.Fatalf("backup password was not encrypted in secrets.yml:\n%s", secrets)
	}

	reloaded, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := reloaded.Server.Backup.Encryption.Password; got != "backup-password-value" {
		t.Fatalf("reloaded backup password = %q, want decrypted value", got)
	}
}

func TestBackupPasswordMigrationWaitsForEncryptionKey(t *testing.T) {
	p := testPaths(t)
	initial := []byte("server:\n  backup:\n    encryption:\n      password: legacy-backup-password\n")
	if err := os.WriteFile(p.ConfigFile, initial, 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load without key: %v", err)
	}
	if got := cfg.Server.Backup.Encryption.Password; got != "legacy-backup-password" {
		t.Fatalf("loaded backup password = %q, want legacy value", got)
	}
	if _, err := os.Stat(filepath.Join(p.Config, "secrets.yml")); !os.IsNotExist(err) {
		t.Fatalf("secrets.yml exists before key provisioning: %v", err)
	}

	if _, err := EnsureEncryptionKey(cfg, func() (string, error) {
		return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", nil
	}); err != nil {
		t.Fatalf("EnsureEncryptionKey: %v", err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save after key provisioning: %v", err)
	}
	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !strings.Contains(string(secrets), "enc:v1:") || strings.Contains(string(secrets), "legacy-backup-password") {
		t.Fatalf("legacy backup password was not encrypted during migration:\n%s", secrets)
	}
	serverConfig, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(serverConfig), "legacy-backup-password") {
		t.Fatalf("legacy password leaked into server.yml:\n%s", serverConfig)
	}
}
