package config

import (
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

func TestSetModePersistsEverySupportedMode(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  mode: development\n"), 0o600); err != nil {
		t.Fatalf("write existing mode: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, mode := range ValidModes {
		if err := SetMode(cfg, mode); err != nil {
			t.Fatalf("SetMode(%q): %v", mode, err)
		}
		if got := PersistedMode(p); got != mode {
			t.Fatalf("PersistedMode() after SetMode(%q) = %q", mode, got)
		}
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
	for _, dir := range []string{"server.d"} {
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
}

func TestConfigDirectoryKeyIsUnknownAndRemoved(t *testing.T) {
	p := testPaths(t)
	const informationalPath = "/operator-note/config"
	if err := os.WriteFile(p.ConfigFile, []byte("config:\n  dir: "+informationalPath+"\nbranding:\n  title: loaded-from-resolved-file\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Path() != p.ConfigFile || cfg.Server.ApplicationName != "loaded-from-resolved-file" {
		t.Fatalf("config.dir changed file resolution: path=%q application_name=%q", cfg.Path(), cfg.Server.ApplicationName)
	}
	if cfg.ConfigPath.Dir != p.Config {
		t.Fatalf("resolved config dir = %q, want %q", cfg.ConfigPath.Dir, p.Config)
	}
	if _, err := os.Stat(p.ConfigFile + ".bak"); err != nil {
		t.Fatalf("unknown config key was not backed up before removal: %v", err)
	}
	cfg.Server.ApplicationName = "saved-with-informational-dir"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read saved server.yml: %v", err)
	}
	if strings.Contains(string(saved), informationalPath) {
		t.Fatalf("saving another setting retained unknown config.dir:\n%s", saved)
	}
}

func TestAnalyticsProviderUsesCanonicalKeyWithoutLegacyTypeMigration(t *testing.T) {
	p := testPaths(t)
	original := []byte("analytics:\n  provider: simple\n  type: google\n")
	if err := os.WriteFile(p.ConfigFile, original, 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Analytics.Type != "simple" || cfg.Server.Tracking.Type != "simple" {
		t.Fatalf("analytics provider = %q (server view %q), want canonical provider simple", cfg.Analytics.Type, cfg.Server.Tracking.Type)
	}
	if warnings := strings.Join(cfg.Warnings(), "\n"); strings.Contains(warnings, "analytics.type") {
		t.Fatalf("unknown analytics.type key produced a compatibility warning: %v", cfg.Warnings())
	}

	backup, err := os.ReadFile(p.ConfigFile + ".bak")
	if err != nil {
		t.Fatalf("read original config backup: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("backup = %q, want original bytes %q", backup, original)
	}

	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read saved server.yml: %v", err)
	}
	if !strings.Contains(string(saved), "provider: simple") || strings.Contains(string(saved), "type: google") {
		t.Fatalf("saved config did not keep only the canonical provider key:\n%s", saved)
	}
}

func TestCanonicalSecurityWebLimitsSEOAndHelpSettings(t *testing.T) {
	p := testPaths(t)
	original := []byte(`security:
  account_lockout:
    soft:
      attempts: 4
      duration: 10m
    hard:
      attempts: 8
      duration: 45m
    permanent:
      attempts: 12
    soft_lock_attempts: 99
  password:
    max_age: 45
    history: 6
    max_age_days: 99
    history_count: 99
  reports:
    retention: 180d
    retention_days: 99
web:
  csp:
    mode: report-only
    enabled: true
limit:
  rate:
    read:
      requests: 200
    write:
      requests: 20
    health:
      requests: 100
    token_ops:
      requests: 8
    auth_failures:
      per_ip: 6
    upload:
      requests: 12
    per_client_max: 300
  timeout:
    read: 45s
    write: 50s
  read_timeout: 999s
seo:
  opengraph:
    image: preview.webp
    type: article
  twitter:
    site: '@redxt'
  og_image: stale.webp
  twitter_handle: '@stale'
page:
  help:
    content: '# Operator help'
`)
	if err := os.WriteFile(p.ConfigFile, original, 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	lockout := cfg.Server.Security.AccountLockout
	if lockout.Soft.Attempts != 4 || lockout.Soft.Duration.Duration() != 10*time.Minute || lockout.Hard.Attempts != 8 || lockout.Hard.Duration.Duration() != 45*time.Minute || lockout.Permanent.Attempts != 12 {
		t.Fatalf("account lockout = %+v", lockout)
	}
	password := cfg.Server.Security.Password
	if password.MaxAgeDays != 45 || password.HistoryCount != 6 || cfg.Server.Security.Reports.Retention.Duration() != 180*24*time.Hour {
		t.Fatalf("security policy = password %+v, reports %+v", password, cfg.Server.Security.Reports)
	}
	if cfg.Web.CSP.Mode != "report-only" || cfg.Limit.Rate.Read.Requests != 200 || cfg.Limit.Rate.AuthFailures.PerIP != 6 || cfg.Limit.Rate.TokenOps.Requests != 8 || cfg.Limit.Timeout.Read.Duration() != 45*time.Second || cfg.Limit.Timeout.Write.Duration() != 50*time.Second {
		t.Fatalf("web or limit settings = CSP %+v, limit %+v", cfg.Web.CSP, cfg.Limit)
	}
	if cfg.Server.SEO.OpenGraph.Image != "preview.webp" || cfg.Server.SEO.Twitter.Site != "@redxt" || cfg.Server.Pages.Help.Content != "# Operator help" || cfg.Server.Pages.Help.MCP != DefaultMCPHelp {
		t.Fatalf("SEO or help settings = SEO %+v, help %+v", cfg.Server.SEO, cfg.Server.Pages.Help)
	}
	if warnings := strings.Join(cfg.Warnings(), "\n"); strings.Contains(warnings, "soft_lock_attempts") || strings.Contains(warnings, "max_age_days") || strings.Contains(warnings, "history_count") || strings.Contains(warnings, "retention_days") || strings.Contains(warnings, "enabled") || strings.Contains(warnings, "read_timeout") || strings.Contains(warnings, "og_image") || strings.Contains(warnings, "twitter_handle") {
		t.Fatalf("unknown legacy keys produced compatibility warnings: %v", cfg.Warnings())
	}
	backup, err := os.ReadFile(p.ConfigFile + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("unknown-key backup = %q, err=%v", backup, err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read saved server.yml: %v", err)
	}
	for _, key := range []string{"soft_lock_attempts:", "max_age_days:", "history_count:", "reports:\n    retention_days:", "read_timeout:", "og_image:", "twitter_handle:", "type: article", "csp:\n    enabled:"} {
		if strings.Contains(string(saved), key) {
			t.Fatalf("saved canonical config retained legacy key %q:\n%s", key, saved)
		}
	}
	for _, key := range []string{"mode: report-only", "retention: 180d", "image: preview.webp", "site: '@redxt'", "content: '# Operator help'", "requests: 200", "read: 45s"} {
		if !strings.Contains(string(saved), key) {
			t.Fatalf("saved config omitted canonical value %q:\n%s", key, saved)
		}
	}
}

func TestSaveDefaultConfigPreservesRuntimeAndCanonicalChanges(t *testing.T) {
	for _, test := range []struct {
		name   string
		update func(*Config)
		want   int
	}{
		{name: "runtime settings", update: func(cfg *Config) { cfg.Server.Backup.Retention.MaxBackups = 3 }, want: 3},
		{name: "canonical settings", update: func(cfg *Config) { cfg.BackupPath.Retention.MaxBackups = 4 }, want: 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := testPaths(t)
			cfg := DefaultConfig()
			cfg.SetPath(p.ConfigFile)
			test.update(cfg)
			if err := cfg.Save(); err != nil {
				t.Fatalf("Save: %v", err)
			}
			if got := cfg.Server.Backup.Retention.MaxBackups; got != test.want {
				t.Fatalf("runtime max_backups = %d, want %d", got, test.want)
			}
			loaded, err := Load(p)
			if err != nil {
				t.Fatalf("Load saved config: %v", err)
			}
			if got := loaded.BackupPath.Retention.MaxBackups; got != test.want {
				t.Fatalf("saved max_backups = %d, want %d", got, test.want)
			}
		})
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
	for _, expected := range []string{"duplicate security.allowlist CIDR", "overly broad security.allowlist CIDR", "invalid security.allowlist CIDR"} {
		if !strings.Contains(warnings, expected) {
			t.Errorf("warnings do not include %q: %s", expected, warnings)
		}
	}
}

func TestLoadBrandingSEOAndWebUISettings(t *testing.T) {
	p := testPaths(t)
	contents := `branding:
    title: Example DNS
    tagline:
      en: English tagline
      de: Deutscher Slogan
    description: Long description
    logo: brand.svg
    theme: light
    accent: '#123ABC'
seo:
    keywords: [dns, hosting]
    author: Example Team
    og_image: stale.webp
    twitter_handle: '@stale'
    title_separator: ' | '
    meta_tags:
      application-name: Example
    canonical_url: https://example.test/base
    noindex: true
    opengraph:
      enabled: false
      image: social.webp
      site_name: Example DNS
    twitter:
      enabled: true
      card: summary
      site: '@example'
      creator: '@author'
    verification:
      google: google-token
      custom:
        - name: custom-verification
          content: custom-token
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
	if len(seo.Keywords) != 2 || seo.Author != "Example Team" || seo.OpenGraph.Image != "social.webp" || seo.Twitter.Site != "@example" || seo.TitleSeparator != " | " || seo.MetaTags["application-name"] != "Example" || seo.Canonical != "https://example.test/base" || !seo.Noindex || seo.OpenGraph.Enabled || seo.Twitter.Card != "summary" || seo.Verification.Google != "google-token" || len(seo.Verification.Custom) != 1 {
		t.Fatalf("SEO settings did not load: %+v", seo)
	}
	if cfg.Branding.Theme != "light" || cfg.Branding.Accent != "#123ABC" {
		t.Fatalf("branding theme settings = %+v", cfg.Branding)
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
	if err := os.WriteFile(p.ConfigFile, []byte("terminal:\n  color: no\n  emoji: false\n"), 0o600); err != nil {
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
			contents := "terminal:\n  color: " + value + "\n"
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
				if strings.Contains(warning, "terminal.color") {
					t.Fatalf("valid output.color produced a warning: %s", warning)
				}
			}
		})
	}
}

func TestInvalidOutputColorEnvironmentFallsBackToConfig(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("terminal:\n  color: sure\n"), 0o600); err != nil {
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
	if got := cfg.Source("terminal.color"); got == "environment variable REDXT_OUTPUT_COLOR" {
		t.Fatalf("invalid environment override was recorded as source: %q", got)
	}
	if len(cfg.Warnings()) == 0 {
		t.Fatal("invalid environment override must warn")
	}
}

func TestConfigYAMLBooleanAliasesAndInvalidLayerFallback(t *testing.T) {
	cfg := DefaultConfig()
	defaults := *DefaultConfig()
	if err := unmarshalConfigYAML([]byte("terminal:\n  emoji: affirmative\n"), cfg, defaults, "base.yml"); err != nil {
		t.Fatalf("load extended boolean: %v", err)
	}
	if cfg.Server.Output.Emoji == nil || !*cfg.Server.Output.Emoji {
		t.Fatal("extended truthy YAML pointer boolean was not accepted")
	}
	if err := unmarshalConfigYAML([]byte("terminal:\n  emoji: invalid\n"), cfg, defaults, "override.yml"); err != nil {
		t.Fatalf("load invalid override: %v", err)
	}
	if cfg.Server.Output.Emoji == nil || !*cfg.Server.Output.Emoji {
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
		"user: cache-user",
	} {
		if !strings.Contains(string(server), want) {
			t.Errorf("server.yml is missing first-run cache setting %q", want)
		}
	}
	if strings.Contains(string(server), "url: unix:///run/valkey/valkey.sock") {
		t.Fatal("Unix cache socket was persisted in db.cache.url instead of host")
	}
}

func TestCanonicalDatabaseSectionLoadsAndSavesCurrentKeys(t *testing.T) {
	p := testPaths(t)
	body := "db:\n  driver: postgres\n  host: db.example.test\n  name: redxt\n  user: redxt\n  tls:\n    mode: verify-full\n    ca: db-ca.pem\n  pool:\n    max_open: 30\n    max_idle: 6\n  cache:\n    type: redis\n    host: cache.example.test\n    user: cache-user\n    db: 3\n    key_prefix: \"custom:\"\n    tls:\n      mode: verify-ca\n      ca: cache-ca.pem\n"
	if err := os.WriteFile(p.ConfigFile, []byte(body), 0o600); err != nil {
		t.Fatalf("write canonical config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Database.Type != "postgres" || cfg.Server.Database.Host != "db.example.test" || cfg.Server.Database.Name != "redxt" {
		t.Fatalf("database settings were not loaded: server=%+v canonical=%+v warnings=%v", cfg.Server.Database, cfg.DB, cfg.Warnings())
	}
	if cfg.Server.Cache.Type != "redis" || cfg.Server.Cache.Host != "cache.example.test" || cfg.Server.Cache.DB != 3 {
		t.Fatalf("cache settings were not loaded: %+v", cfg.Server.Cache)
	}
	if cfg.Server.Database.SSLMode != "verify-full" || cfg.Server.Database.SSLCA != "db-ca.pem" || cfg.Server.Database.MaxOpenConns != 30 || cfg.Server.Database.MaxIdleConns != 6 {
		t.Fatalf("database TLS or pool settings were not loaded: %+v", cfg.Server.Database)
	}
	if cfg.Server.Cache.Username != "cache-user" || cfg.Server.Cache.Prefix != "custom:" || cfg.Server.Cache.TLSMode != "verify-ca" || cfg.Server.Cache.TLSCA != "cache-ca.pem" {
		t.Fatalf("cache user, prefix, or TLS settings were not loaded: %+v", cfg.Server.Cache)
	}
	cfg.Server.Database.Name = "redxt-next"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if !strings.Contains(string(saved), "db:") || !strings.Contains(string(saved), "name: redxt-next") || !strings.Contains(string(saved), "max_open: 30") || !strings.Contains(string(saved), "key_prefix:") || !strings.Contains(string(saved), "custom:") || strings.Contains(string(saved), "database:") || strings.Contains(string(saved), "sslmode:") || strings.Contains(string(saved), "username: cache-user") {
		t.Fatalf("Save did not preserve the canonical db.* layout:\n%s", saved)
	}
}

func TestOldNestedDatabaseConfigIsNotMigrated(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  database:\n    driver: postgres\n"), 0o600); err != nil {
		t.Fatalf("write old config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Database.Type != "sqlite" {
		t.Fatalf("old nested database key was migrated: driver=%q", cfg.Server.Database.Type)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read rewritten config: %v", err)
	}
	if strings.Contains(string(saved), "database:") {
		t.Fatalf("old nested database key was retained:\n%s", saved)
	}
}

func TestOverlaySettingsUseCanonicalRootSections(t *testing.T) {
	p := testPaths(t)
	body := "tor:\n  enabled: true\n  publish_address: true\ni2p:\n  enabled: false\n  publish_address: true\n"
	if err := os.WriteFile(p.ConfigFile, []byte(body), 0o600); err != nil {
		t.Fatalf("write canonical overlay config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Server.Tor.Enabled || !cfg.Server.Tor.PublishAddress {
		t.Fatalf("Tor settings were not loaded: %+v", cfg.Server.Tor)
	}
	if cfg.Server.I2P.Enabled || !cfg.Server.I2P.PublishAddress {
		t.Fatalf("I2P settings were not loaded: %+v", cfg.Server.I2P)
	}
	cfg.Server.Tor.PublishAddress = false
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if !strings.Contains(string(saved), "tor:\n") || !strings.Contains(string(saved), "publish_address: false") || strings.Contains(string(saved), "server:\n  tor:") || strings.Contains(string(saved), "expose:") {
		t.Fatalf("Save did not retain the canonical overlay layout:\n%s", saved)
	}
}

func TestOldNestedOverlaySettingsAreNotMigrated(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  tor:\n    enabled: false\n    expose: true\n"), 0o600); err != nil {
		t.Fatalf("write old overlay config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Server.Tor.Enabled || cfg.Server.Tor.PublishAddress {
		t.Fatalf("old nested overlay keys affected current settings: %+v", cfg.Server.Tor)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read rewritten config: %v", err)
	}
	if strings.Contains(string(saved), "server:\n  tor:") || strings.Contains(string(saved), "expose:") {
		t.Fatalf("old overlay keys were retained:\n%s", saved)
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
			contents := "cluster:\n    prune_after: " + tt.raw + "\n"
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

func TestSchedulerTaskTimeoutIsNotAConfigurationKey(t *testing.T) {
	p := testPaths(t)
	contents := "scheduler:\n  backup_daily:\n    timeout: 5m\n    retry_on_fail: true\n    retry_delay: 2s\n    description: injected\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Server.Scheduler.Tasks["backup_daily"].Timeout.Duration(); got != time.Hour {
		t.Fatalf("backup_daily deadline metadata = %s, want fixed one-hour cap", got)
	}
	if task := cfg.Server.Scheduler.Tasks["backup_daily"]; task.RetryOnFail || task.RetryDelay != 0 || task.Description != "" {
		t.Fatalf("persisted metadata keys changed built-in task metadata: %+v", task)
	}
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	for _, key := range []string{"timeout:", "retry_on_fail:", "retry_delay:", "description:"} {
		if strings.Contains(string(saved), key) {
			t.Fatalf("scheduler metadata key %q was persisted:\n%s", key, saved)
		}
	}
}

func TestBackupRetentionUsesServerBackupSection(t *testing.T) {
	p := testPaths(t)
	contents := "backup:\n  retention:\n    daily: 3\n    weekly: 2\nscheduler:\n  backup_daily:\n    enabled: false\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Scheduler.Tasks["backup_daily"].Enabled {
		t.Fatalf("backup_daily.enabled was not loaded from the canonical scheduler section: task=%+v warnings=%v", cfg.Scheduler.Tasks["backup_daily"], cfg.Warnings())
	}
	if got := cfg.Server.Backup.Retention; got.MaxBackups != 3 || got.KeepWeekly != 2 {
		t.Fatalf("backup.retention = %+v, want daily 3 and weekly 2", got)
	}
	saved, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if !strings.Contains(string(saved), "daily: 3") || !strings.Contains(string(saved), "retention:") {
		t.Fatalf("server.yml omitted backup.retention:\n%s", saved)
	}
	if !strings.Contains(string(saved), "backup_daily:") || !strings.Contains(string(saved), "enabled: false") {
		t.Fatalf("server.yml changed an unrelated scheduler task:\n%s", saved)
	}
}

func TestInvalidPrivacyLayerValueFallsThroughAndWarns(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Privacy.Consent.Message = "lower layer consent message"
	invalid := strings.Repeat("x", 2001)
	data := []byte("privacy:\n    consent:\n      message: " + invalid + "\n")
	if err := unmarshalConfigYAML(data, cfg, *DefaultConfig(), "server.d/privacy.yml"); err != nil {
		t.Fatalf("unmarshalConfigYAML: %v", err)
	}
	if got := cfg.Privacy.Consent.Message; got != "lower layer consent message" {
		t.Fatalf("invalid message replaced lower-layer value with %q", got)
	}
	warnings := cfg.Warnings()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "key privacy.consent.message") || !strings.Contains(warnings[0], "using the next lower value") {
		t.Fatalf("privacy validation warnings = %v", warnings)
	}
}

func TestPrivacyConsentUsesFlatSchema(t *testing.T) {
	cfg := DefaultConfig()
	data := []byte("privacy:\n    consent:\n      policy_text: Updated policy\n      policy_url: /privacy/policy\n      policy_version: 2.1\n      buttons_accept: Continue\n      buttons_decline: No thanks\n")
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
	if err := ValidatePrivacy(value); err == nil || !strings.Contains(err.Error(), "privacy.data.sharing") {
		t.Fatalf("ValidatePrivacy() error = %v, want sharing limit", err)
	}
	value = DefaultConfig().Server.Privacy
	value.ThirdParty.Services = []ThirdPartyService{{Name: "Metrics", Purpose: "Analytics", DataSent: "Usage data", PolicyURL: "/privacy"}}
	if err := ValidatePrivacy(value); err == nil || !strings.Contains(err.Error(), "policy_url") {
		t.Fatalf("ValidatePrivacy() error = %v, want HTTPS policy URL requirement", err)
	}
}

func TestLoadExtraUsernameBlocklist(t *testing.T) {
	p := testPaths(t)
	contents := "user:\n  reserved_names:\n      - '  BrandName  '\n      - 'Ｔｅｓｔ'\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"brandname", "test"}
	got := cfg.User.ReservedNames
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
	contents := `security:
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
	contents := `compliance:
  standards: [hipaa]
security:
  password:
    min_length: 9
    max_age: 30
    history: 4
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
	contents := "mfa:\n  admin_required: true\n  methods: [unknown]\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.MFA.AdminRequired || !reflect.DeepEqual(cfg.MFA.Methods, []string{"totp", "passkey"}) {
		t.Fatalf("invalid MFA methods were not replaced by defaults: %+v", cfg.MFA)
	}
	warnings := cfg.Warnings()
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "mfa.methods") {
		t.Fatalf("MFA validation warnings = %v", warnings)
	}
}

func TestLoadRestoreLimits(t *testing.T) {
	p := testPaths(t)
	contents := `restore:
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

func TestSecretsFileWinsAndCannotOverrideNonSecretSettings(t *testing.T) {
	p := testPaths(t)
	serverYAML := "server:\n  port: 6444\nsecurity:\n  encryption_key: from-server\n"
	if err := os.WriteFile(p.ConfigFile, []byte(serverYAML), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	secretsYAML := "security:\n  encryption_key: from-secrets\n  encryption_key_version: 2\n  port: 6550\n"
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
	if got := cfg.Source("security.encryption_key"); got != secretsPath {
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
    providers:
      - name: forge
        display_name: Forge
        client_id: forge-client
        client_secret: from-server
        scopes: [openid, profile]
  ldap:
    providers:
      - name: company
        server: ldaps://directory.example.test
        bind_password: ldap-from-server
  saml:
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
	secretsYAML := `security:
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
	if err := os.WriteFile(p.ConfigFile, []byte("user:\n  reserved_names:\n      - base-entry\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	dir := filepath.Join(p.Config, "server.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("create server.d: %v", err)
	}
	first := filepath.Join(dir, "10-first.yml")
	later := filepath.Join(dir, "20-later.yaml")
	for path, value := range map[string]string{
		first: "user:\n  reserved_names:\n      - first-entry\n",
		later: "user:\n  reserved_names:\n      - later-entry\n",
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

func TestLoadPreservesInvalidOperatorToken(t *testing.T) {
	p := testPaths(t)
	secretsPath := filepath.Join(p.Config, "secrets.yml")
	invalid := "server:\n  operator_token: invalid-token\n"
	if err := os.WriteFile(secretsPath, []byte(invalid), 0o600); err != nil {
		t.Fatalf("write secrets.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load(): %v", err)
	}
	if cfg.Server.Token != "invalid-token" {
		t.Fatalf("server.operator_token = %q, want the invalid value preserved", cfg.Server.Token)
	}
	if cfg.SecretsUnavailable() {
		t.Fatal("valid YAML secrets file reported unavailable")
	}
}

func TestLoadExplicitNullFallsBackToLowerConfigLayer(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: 6444\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	dir := filepath.Join(p.Config, "server.d")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("create server.d: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "override.yml"), []byte("server:\n  port: null\n"), 0o600); err != nil {
		t.Fatalf("write drop-in: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 6444 {
		t.Fatalf("server.port null did not preserve the lower server.yml value: %d", cfg.Server.Port)
	}
	if !hasWarning(cfg.Warnings(), filepath.Join(p.Config, "server.d", "override.yml"), "server.port") {
		t.Fatalf("warnings = %v, want source and key for explicit null", cfg.Warnings())
	}
}

func TestLoadInvalidDropInScalarFallsBackToLowerLayer(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "wrong type", body: "server:\n  port: not-a-port\n"},
		{name: "duplicate", body: "server:\n  port: 6401\n  port: 6402\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := testPaths(t)
			if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: 6444\n"), 0o600); err != nil {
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
			if cfg.Server.Port != 6444 {
				t.Fatalf("invalid drop-in value did not preserve the lower server.yml value: %d", cfg.Server.Port)
			}
			if !hasWarning(cfg.Warnings(), dropIn, "server.port") {
				t.Fatalf("warnings = %v, want source and key", cfg.Warnings())
			}
		})
	}
}

func TestLoadDuplicateScalarKeyResetsOnlyThatKey(t *testing.T) {
	p := testPaths(t)
	contents := "server:\n  port: 6401\n  port: 6402\n  address: 127.0.0.1\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port < 64000 || cfg.Server.Port > 64999 || cfg.Server.Listen != "127.0.0.1" {
		t.Fatalf("config after duplicate key = port %d, address %q; want a random 64xxx port and 127.0.0.1", cfg.Server.Port, cfg.Server.Listen)
	}
	if !hasWarning(cfg.Warnings(), p.ConfigFile, "server.port") {
		t.Fatalf("warnings = %v, want the source and invalid key", cfg.Warnings())
	}
}

func TestLoadWrongYAMLTypeResetsOnlyThatKey(t *testing.T) {
	p := testPaths(t)
	contents := "server:\n  port: not-a-port\n  address: 127.0.0.1\n"
	if err := os.WriteFile(p.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port < 64000 || cfg.Server.Port > 64999 || cfg.Server.Listen != "127.0.0.1" {
		t.Fatalf("config after wrong value type = port %d, address %q; want a random 64xxx port and 127.0.0.1", cfg.Server.Port, cfg.Server.Listen)
	}
	if !hasWarning(cfg.Warnings(), p.ConfigFile, "server.port") {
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
	dir := filepath.Join(p.Config, "server.d")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("create server.d: %v", err)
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

func TestLoadKeepsExistingValues(t *testing.T) {
	p := testPaths(t)
	body := "server:\n  address: 127.0.0.1\n  port: 8053\n  base_path: /redxt/\n"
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
	body := "logging:\n  level: chatty\ndb:\n  driver: oracle\n"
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

func TestRemoteLokiCredentialsArePersistedOnlyAsSecrets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Metrics.Loki.PushToken = "push-token-value"
	cfg.Metrics.Loki.StatusToken = "pull-token-value"
	cfg.Metrics.Loki.User = "basic-user"
	cfg.Metrics.Loki.Password = "basic-password"
	secrets := persistableSecretValues(cfg)
	paths := make(map[string]any, len(secrets))
	for _, secret := range secrets {
		paths[strings.Join(secret.path, ".")] = secret.value
	}
	for key, want := range map[string]any{
		"metric.loki.push_token":   "push-token-value",
		"metric.loki.status_token": "pull-token-value",
		"metric.loki.user":         "basic-user",
		"metric.loki.password":     "basic-password",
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

func TestLoadAcceptsDualPortConfig(t *testing.T) {
	p := testPaths(t)
	if err := os.WriteFile(p.ConfigFile, []byte("server:\n  port: \"8090,8443\"\nssl:\n  enabled: \"true\"\n"), 0o600); err != nil {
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

func TestLoadNormalizesOrderedDatabaseURLList(t *testing.T) {
	p := testPaths(t)
	list := "postgresql://dbuser:p,with,comma@pg.example:5432/redxt,mariadb://dbuser:other@mysql.example:3306/redxt,Server=tcp:sql.example,1433;Database=redxt;UID=dbuser;PWD=sqlsecret;Encrypt=yes;" // trufflehog:ignore
	t.Setenv("DATABASE_URL", list)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Database.Type != "sqlite" || cfg.Server.Database.URL != "" {
		t.Fatalf("primary database = driver %q URL %q, want SQLite selector and empty URL", cfg.Server.Database.Type, cfg.Server.Database.URL)
	}
	want := []struct{ key, driver string }{{"1.postgres", "postgres"}, {"2.mysql", "mysql"}, {"3.mssql", "mssql"}}
	if len(cfg.DB.Cluster) != len(want) {
		t.Fatalf("cluster members = %d, want %d", len(cfg.DB.Cluster), len(want))
	}
	for index, expected := range want {
		member := cfg.DB.Cluster[index]
		if member.Key != expected.key || member.Type != expected.driver {
			t.Fatalf("member %d = key %q driver %q, want %q / %q", index+1, member.Key, member.Type, expected.key, expected.driver)
		}
	}
	if !strings.Contains(cfg.DB.Cluster[0].Database.URL, "p,with,comma@pg.example") || !strings.Contains(cfg.DB.Cluster[2].Database.URL, "sql.example,1433") {
		t.Fatalf("member URLs lost a password comma or SQL Server port: %+v", cfg.DB.Cluster)
	}
	server, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(server), "db.url:") || strings.Contains(string(server), "p,with,comma") || strings.Contains(string(server), "sqlsecret") {
		t.Fatalf("server.yml retained db.url or URL credentials: %s", server)
	}
	secrets, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	for _, credential := range []string{"p,with,comma", "other", "sqlsecret"} {
		if !strings.Contains(string(secrets), credential) {
			t.Fatalf("secrets.yml omitted a member credential %q", credential)
		}
	}
}

func TestLoadNormalizesDatabaseURLListFromConfig(t *testing.T) {
	p := testPaths(t)
	list := "postgres://dbuser:secret@pg.example/redxt,mysql://dbuser:secret@mysql.example/redxt" // trufflehog:ignore
	if err := os.WriteFile(p.ConfigFile, []byte("db:\n  url: "+list+"\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.DB.Cluster) != 2 || cfg.DB.Cluster[0].Key != "1.postgres" || cfg.DB.Cluster[1].Key != "2.mysql" {
		t.Fatalf("normalized members = %+v", cfg.DB.Cluster)
	}
	server, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(server), "db.url:") || strings.Contains(string(server), "secret@") {
		t.Fatalf("server.yml retained db.url or member credentials: %s", server)
	}
}

func TestLoadRejectsDatabaseURLListContainingSQLiteWithoutSaving(t *testing.T) {
	p := testPaths(t)
	list := "postgres://dbuser:private@pg.example/redxt,sqlite:///tmp/private.db" // trufflehog:ignore
	t.Setenv("DATABASE_URL", list)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.StartupErrors()) != 1 || !strings.Contains(cfg.StartupErrors()[0], "db.url") || !strings.Contains(cfg.StartupErrors()[0], "2") {
		t.Fatalf("startup errors = %v, want one db.url error naming member 2", cfg.StartupErrors())
	}
	if strings.Contains(cfg.StartupErrors()[0], "private") || strings.Contains(cfg.StartupErrors()[0], list) {
		t.Fatalf("startup error leaked a connection value: %q", cfg.StartupErrors()[0])
	}
	if len(cfg.DB.Cluster) != 0 {
		t.Fatalf("invalid list created cluster members: %+v", cfg.DB.Cluster)
	}
	if _, err := os.Stat(p.ConfigFile); !os.IsNotExist(err) {
		t.Fatalf("invalid first-run list wrote server.yml; stat error = %v", err)
	}
}

func TestSaveRemovesSanitizedDatabaseURLFromSecrets(t *testing.T) {
	p := testPaths(t)
	secretPath := filepath.Join(p.Config, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("db:\n  url: libsql://db.example/redxt?jwt=old-token\n"), 0o600); err != nil {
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
	cfg.Security.EncryptionKey = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
	cfg.Security.EncryptionKeyVersion = 1
	cfg.Agent.SigningKey = "private-ed25519-key"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(cfg.secretsPath)
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if strings.Contains(string(data), cfg.Agent.SigningKey) || !strings.Contains(string(data), "enc:v1:") {
		t.Fatalf("signing key was not encrypted in secrets.yml: %s", data)
	}
	loaded, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Agent.SigningKey != cfg.Agent.SigningKey {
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
	if err := os.WriteFile(p.ConfigFile, []byte("ssl:\n  letsencrypt:\n    dns:\n      credentials:\n        CF_DNS_API_TOKEN: plaintext-provider-token\n"), 0o600); err != nil {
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

	cfg.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Security.EncryptionKeyVersion = 1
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
	initial := "ssl:\n  letsencrypt:\n    dns:\n      credentials:\n        DNSUPDATE_TSIG_FILE: /etc/certbot/dns.conf\n        DNSUPDATE_TSIG_KEY: acme.example.test.\n        DNSUPDATE_TSIG_SECRET: plaintext-secret\n        DNSUPDATE_TSIG_ALGORITHM: hmac-sha256.\n"
	if err := os.WriteFile(p.ConfigFile, []byte(initial), 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Security.EncryptionKeyVersion = 1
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

func TestSaveRefusesPlaintextDNSCredentialsWithoutEncryptionKey(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SetPath(filepath.Join(t.TempDir(), "server.yml"))
	cfg.SSL.LetsEncrypt.DNS.Credentials = map[string]string{"CF_DNS_API_TOKEN": "do-not-write"}
	if err := cfg.Save(); err == nil {
		t.Fatal("Save accepted DNS credentials without an encryption key")
	}
}

func TestBackupPasswordIsEncryptedInSecretsAndDecryptedOnLoad(t *testing.T) {
	p := testPaths(t)
	cfg := DefaultConfig()
	cfg.SetPath(p.ConfigFile)
	cfg.Security.EncryptionKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Security.EncryptionKeyVersion = 1
	cfg.BackupPath.Encryption.Password = "backup-password-value"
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
	if got := reloaded.BackupPath.Encryption.Password; got != "backup-password-value" {
		t.Fatalf("reloaded backup password = %q, want decrypted value", got)
	}
}
