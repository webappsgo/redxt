package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/common/i18n"
	"gopkg.in/yaml.v3"
)

func TestValidateApplicationModeValues(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
	}{
		{input: "production", want: "production"},
		{input: "development", want: "development"},
		{input: "debug", want: "debug"},
		{input: "DeBuG", want: "debug"},
	} {
		t.Run(test.input, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Server.Mode = test.input
			cfg.Validate()
			if cfg.Server.Mode != test.want {
				t.Fatalf("server.mode = %q, want %q", cfg.Server.Mode, test.want)
			}
		})
	}

	cfg := DefaultConfig()
	cfg.Server.Mode = "staging"
	cfg.Validate()
	if cfg.Server.Mode != DefaultMode {
		t.Fatalf("invalid server.mode = %q, want default %q", cfg.Server.Mode, DefaultMode)
	}
}

func TestValidateDatabaseTLSModes(t *testing.T) {
	wantModes := []string{"disable", "prefer", "require", "verify-ca", "verify-full"}
	if !reflect.DeepEqual(DatabaseSSLModes, wantModes) {
		t.Fatalf("database TLS schema modes = %#v, want %#v", DatabaseSSLModes, wantModes)
	}
	for _, mode := range []string{"disable", "prefer", "require", "verify-ca", "verify-full"} {
		t.Run(mode, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Server.Database.SSLMode = mode
			cfg.Validate()
			if cfg.Server.Database.SSLMode != mode {
				t.Fatalf("db.tls.mode = %q, want %q", cfg.Server.Database.SSLMode, mode)
			}
		})
	}

	cfg := DefaultConfig()
	cfg.Server.Database.SSLMode = "unknown"
	cfg.Validate()
	if cfg.Server.Database.SSLMode != "" {
		t.Fatalf("invalid db.tls.mode = %q, want empty default", cfg.Server.Database.SSLMode)
	}

	cfg = DefaultConfig()
	cfg.DB.Cluster = DBClusterSettings{{Key: "1.postgres", Type: "postgres", TLS: DatabaseTLSSettings{Mode: "verify-ca"}}}
	cfg.Validate()
	if got := cfg.DB.Cluster[0].TLS.Mode; got != "verify-ca" {
		t.Fatalf("db.cluster.1.postgres.tls.mode = %q, want verify-ca", got)
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: "/"},
		{name: "root", in: "/", want: "/"},
		{name: "leading slash added", in: "redxt", want: "/redxt"},
		{name: "trailing slash removed", in: "/redxt/", want: "/redxt"},
		{name: "nested", in: "/a/b/", want: "/a/b"},
		{name: "space trimmed", in: "  /redxt  ", want: "/redxt"},
		{name: "only slashes", in: "///", want: "/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeBaseURL(tt.in); got != tt.want {
				t.Fatalf("NormalizeBaseURL(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestValidateCORS(t *testing.T) {
	for _, value := range []string{"", "*", "fqdn", "remote", "https://example.test", "https://example.test:8443,http://xn--bcher-kva.example"} {
		if err := ValidateCORS(value); err != nil {
			t.Errorf("ValidateCORS(%q) = %v", value, err)
		}
	}
	for _, value := range []string{"https://", "https://example.test/path", "https://user@example.test", "https://example.test:70000", "https://a.test,,https://b.test", "*,https://a.test"} {
		if err := ValidateCORS(value); err == nil {
			t.Errorf("ValidateCORS(%q) succeeded", value)
		}
	}
}

func TestValidPublicOrigin(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"https://example.com", true},
		{"https://example.com:8443", true},
		{"http://127.0.0.1:8080", true},
		{"http://10.0.0.10:8080", true},
		{"https://8.8.8.8", false},
		{"http://8.8.8.8", false},
		{"https://[2001:4860:4860::8888]", false},
		{"http://private.example", false},
		{"https://example.com/path", false},
		{"https://user@example.com", false},
		{"https://example.com?query", false},
		{"ftp://example.com", false},
		{"https://singlelabel", false},
		{"https://bad..example.com", false},
		{"https://-bad.example.com", false},
		{"https://bad-.example.com", false},
		{"https://bad_label.example.com", false},
		{"https://example.com.", true},
		{"https://localhost", true},
		{"http://service.localhost", true},
		{"https://node.onion", true},
		{"http://node.onion", true},
		{"http://node.i2p", true},
		{"http://node.exit", true},
		{"https://example.com:70000", false},
	}
	for _, test := range tests {
		t.Run(test.value, func(t *testing.T) {
			if got := ValidPublicOrigin(test.value); got != test.want {
				t.Fatalf("ValidPublicOrigin(%q) = %v, want %v", test.value, got, test.want)
			}
		})
	}
}

func TestValidPublicOriginAllowsNodeOwnedPublicIP(t *testing.T) {
	ownIP := net.ParseIP("8.8.8.8")
	if !validPublicOrigin("https://8.8.8.8", []net.IP{ownIP}) {
		t.Fatal("HTTPS origin using a node-owned public IP was rejected")
	}
	if validPublicOrigin("http://8.8.8.8", []net.IP{ownIP}) {
		t.Fatal("HTTP origin using a node-owned public IP was accepted")
	}
}

func TestValidateInvalidPublicOriginFallsBackToUnset(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.PublicOrigin = "https://example.com/path"
	cfg.Validate()
	if cfg.Server.PublicOrigin != "" {
		t.Fatalf("server.public_origin = %q, want empty", cfg.Server.PublicOrigin)
	}
	if len(cfg.Warnings()) == 0 {
		t.Fatal("invalid server.public_origin did not produce a warning")
	}
}

func TestBlocklistDefaultsAndSourceValidation(t *testing.T) {
	defaults := DefaultConfig().Server.Security.Blocklists
	if !defaults.Enabled || !defaults.AutoUpdate || defaults.Action != "reject" || !defaults.LogBlocked {
		t.Fatalf("blocklist defaults = %#v", defaults)
	}

	cfg := DefaultConfig()
	cfg.Server.Security.Blocklists.Action = "invalid"
	cfg.Server.Security.Blocklists.ExtraSources = []SecurityBlocklistSource{
		{ID: "good-feed", Type: "ip", URL: "https://example.com/feed"},
		{ID: "http-feed", Type: "domain", URL: "http://example.com/feed"},
		{ID: "wrong-format", Type: "domain", Format: "hosts", URL: "https://example.com/feed"},
		{ID: "firehol_level1", Type: "ip", URL: "https://example.com/feed"},
		{ID: "disabled-feed", Type: "domain", URL: "https://example.com/domains", Enabled: boolPointer(false)},
	}
	if !cfg.Validate() {
		t.Fatal("Validate() did not report invalid blocklist settings")
	}
	settings := cfg.Server.Security.Blocklists
	if settings.Action != "reject" || len(settings.ExtraSources) != 2 {
		t.Fatalf("normalized blocklist settings = %#v", settings)
	}
	if settings.ExtraSources[0].Enabled == nil || !*settings.ExtraSources[0].Enabled {
		t.Fatalf("omitted enabled did not default to true: %#v", settings.ExtraSources[0])
	}
	if settings.ExtraSources[1].Enabled == nil || *settings.ExtraSources[1].Enabled {
		t.Fatalf("explicit disabled setting was not preserved: %#v", settings.ExtraSources[1])
	}
}

func boolPointer(value bool) *bool { return &value }

func TestGeoIPConfigUsesAlwaysOnPolicySchema(t *testing.T) {
	defaults := DefaultConfig()
	if defaults.Server.GeoIP.UnknownBehavior != "allow" || defaults.Server.GeoIP.TorBehavior != "allow" {
		t.Fatalf("GeoIP defaults = %+v, want allow behavior for unknown and Tor requests", defaults.Server.GeoIP)
	}
	encoded, err := yaml.Marshal(defaults.Server.GeoIP)
	if err != nil {
		t.Fatal(err)
	}
	for _, removed := range []string{"enabled:", "dir:", "databases:"} {
		if strings.Contains(string(encoded), removed) {
			t.Errorf("default GeoIP config contains removed setting %q:\n%s", removed, encoded)
		}
	}

	defaults.Server.GeoIP = GeoIP{
		DenyCountries:       []string{" cn ", "CN", "bad"},
		AllowCountries:      []string{"us"},
		UnknownBehavior:     "reject",
		TorBehavior:         "block",
		ContentRestrictions: map[string][]string{"us": {"dataset:42", "article:post_1", "bad id"}, "invalid": {"dataset:about"}},
		Presets:             map[string][]string{"Office": {"us", "US", "bad"}},
	}
	defaults.Validate()
	policy := defaults.Server.GeoIP
	if !reflect.DeepEqual(policy.DenyCountries, []string{"CN"}) || !reflect.DeepEqual(policy.AllowCountries, []string{"US"}) {
		t.Errorf("country lists = deny:%v allow:%v", policy.DenyCountries, policy.AllowCountries)
	}
	if policy.UnknownBehavior != "allow" || policy.TorBehavior != "block" {
		t.Errorf("unknown/tor behavior = %q/%q", policy.UnknownBehavior, policy.TorBehavior)
	}
	if !reflect.DeepEqual(policy.ContentRestrictions, map[string][]string{"US": {"dataset:42"}}) {
		t.Errorf("content restrictions = %v", policy.ContentRestrictions)
	}
	if !reflect.DeepEqual(policy.Presets, map[string][]string{"Office": {"US"}}) {
		t.Errorf("presets = %v", policy.Presets)
	}
	if len(defaults.Warnings()) == 0 {
		t.Error("invalid GeoIP policy values produced no warnings")
	}
}

func TestRateLimitConfigHasNoEnableToggle(t *testing.T) {
	encoded, err := yaml.Marshal(DefaultConfig().Server.RateLimit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "enabled:") {
		t.Errorf("rate-limit config exposes a removable enable toggle:\n%s", encoded)
	}
}

func TestNormalizeUpdateBranch(t *testing.T) {
	for input, want := range map[string]string{
		"stable": "stable", "BETA": "beta", "devel": "devel", "daily": "devel",
		"rolling": "devel", "dev": "devel", "development": "devel",
	} {
		got, ok := NormalizeUpdateBranch(input)
		if !ok || got != want {
			t.Errorf("NormalizeUpdateBranch(%q) = (%q, %v), want (%q, true)", input, got, ok, want)
		}
	}
	if got, ok := NormalizeUpdateBranch("nightly"); ok || got != "" {
		t.Errorf("NormalizeUpdateBranch(nightly) = (%q, %v), want empty and false", got, ok)
	}
	cfg := DefaultConfig()
	cfg.Server.Update.Branch = "daily"
	cfg.Validate()
	if got := cfg.Server.Update.Branch; got != "devel" {
		t.Errorf("validated update.branch = %q, want canonical devel", got)
	}
}

func TestValidateNormalizesExtraUsernameBlocklist(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Users.UsernameBlocklistExtra = []string{"  Company ", "Ｔｅｓｔ", "", " company "}
	if !cfg.Validate() {
		t.Fatal("Validate() did not report normalized username blocklist entries")
	}
	want := []string{"company", "test", "company"}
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

func TestValidateDNSListener(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DNS.Address = "not-an-address"
	cfg.DNS.Port = 70000
	cfg.DNS.QueryLogRetentionDays = 0
	cfg.DNS.DoT.Address = "not-an-address"
	cfg.DNS.DoT.Port = 70000
	cfg.DNS.DoQ.Address = "not-an-address"
	cfg.DNS.DoQ.Port = 70000
	if !cfg.Validate() {
		t.Fatal("Validate() did not report invalid DNS listener settings")
	}
	if cfg.DNS.Address != "" || cfg.DNSAddress() != cfg.Server.Listen {
		t.Fatalf("invalid DNS address fallback = %q, want inherited server address %q", cfg.DNSAddress(), cfg.Server.Listen)
	}
	if cfg.DNS.Port != 53 {
		t.Fatalf("DNS port = %d, want standard port 53", cfg.DNS.Port)
	}
	if cfg.DNS.QueryLogRetentionDays != 30 {
		t.Fatalf("DNS query-log retention = %d days, want default 30", cfg.DNS.QueryLogRetentionDays)
	}
	if cfg.DNS.DoT.Address != "" || cfg.DoTAddress() != cfg.DNSAddress() {
		t.Fatalf("invalid DoT address fallback = %q, want inherited DNS address %q", cfg.DoTAddress(), cfg.DNSAddress())
	}
	if cfg.DNS.DoT.Port != 853 {
		t.Fatalf("DoT port = %d, want standard port 853", cfg.DNS.DoT.Port)
	}
	if cfg.DNS.DoQ.Address != "" || cfg.DoQAddress() != cfg.DNSAddress() {
		t.Fatalf("invalid DoQ address fallback = %q, want inherited DNS address %q", cfg.DoQAddress(), cfg.DNSAddress())
	}
	if cfg.DNS.DoQ.Port != 853 {
		t.Fatalf("DoQ port = %d, want standard port 853", cfg.DNS.DoQ.Port)
	}
	if len(cfg.Warnings()) < 6 {
		t.Fatalf("warnings = %v, want a warning for each invalid DNS setting", cfg.Warnings())
	}
	cfg.DNS.Address = "[::1]"
	cfg.Validate()
	if cfg.DNSAddress() != "::1" {
		t.Fatalf("bracketed DNS address = %q, want normalized IPv6 address ::1", cfg.DNSAddress())
	}
}

func TestValidateTFTPListenerAndSourcePolicy(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TFTP.Address = "not-an-address"
	cfg.TFTP.Port = 70000
	cfg.TFTP.AccessCIDRs = []string{"all", "192.168.4.0/24"}
	if !cfg.Validate() {
		t.Fatal("Validate() did not report invalid TFTP settings")
	}
	if cfg.TFTP.Address != "" || cfg.TFTPAddress() != cfg.Server.Listen {
		t.Fatalf("invalid TFTP address fallback = %q, want server listen address %q", cfg.TFTPAddress(), cfg.Server.Listen)
	}
	if cfg.TFTP.Port != 69 {
		t.Fatalf("TFTP port = %d, want standard port 69", cfg.TFTP.Port)
	}
	if len(cfg.TFTP.AccessCIDRs) != 0 {
		t.Fatalf("invalid TFTP policy = %v, want default private policy", cfg.TFTP.AccessCIDRs)
	}
	cfg.TFTP.AccessCIDRs = []string{"192.168.4.0/24", "2001:db8:1234:5678::/64"}
	cfg.Validate()
	if len(cfg.TFTP.AccessCIDRs) != 2 {
		t.Fatalf("valid TFTP policy = %v, want both dual-stack CIDRs", cfg.TFTP.AccessCIDRs)
	}
}

func TestValidateMaintenanceSettings(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Maintenance.SelfHealing.RetryInterval = 0
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = -1
	cfg.Server.Maintenance.Cleanup.DiskThreshold = 101
	cfg.Server.Maintenance.Cleanup.LogRetentionDays = -1
	if !cfg.Validate() {
		t.Fatal("Validate() did not report invalid maintenance settings")
	}
	want := DefaultConfig().Server.Maintenance
	if cfg.Server.Maintenance != want {
		t.Fatalf("maintenance settings = %+v, want defaults %+v", cfg.Server.Maintenance, want)
	}
}

func TestValidateTrackingConfiguration(t *testing.T) {
	valid := []Tracking{
		{Type: "google", ID: "G-ABC123"},
		{Type: "matomo", ID: "1", URL: "https://analytics.example.test"},
		{Type: "piwik", ID: "2", URL: "https://analytics.example.test"},
		{Type: "owa", ID: "site", URL: "https://analytics.example.test"},
		{Type: "fathom", ID: "ABCDEFGH"},
		{Type: "plausible", ID: "example.test"},
		{Type: "umami", ID: "550e8400-e29b-41d4-a716-446655440000", URL: "https://analytics.example.test"},
		{Type: "simple"},
		{Type: "cloudflare", ID: "beacon-token"},
	}
	for _, tracking := range valid {
		t.Run(tracking.Type, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Server.Tracking = tracking
			if cfg.Validate() && cfg.Server.Tracking.Type == "" {
				t.Fatalf("valid %s configuration was disabled: %v", tracking.Type, cfg.Warnings())
			}
			if cfg.Server.Tracking.Type != tracking.Type {
				t.Fatalf("tracking config = %+v, want type %q", cfg.Server.Tracking, tracking.Type)
			}
		})
	}

	cfg := DefaultConfig()
	cfg.Server.Tracking = Tracking{Type: "umami", ID: "not-a-uuid", URL: "http://analytics.example.test"}
	if !cfg.Validate() || cfg.Server.Tracking != (Tracking{}) {
		t.Fatalf("invalid tracking config = %+v, want disabled defaults", cfg.Server.Tracking)
	}
}

func TestValidateSecurityTokenPolicy(t *testing.T) {
	defaults := DefaultConfig().Server.Security.Tokens
	if defaults.DefaultExpiry.Duration() != 0 || defaults.MaxExpiry.Duration() != 365*24*time.Hour || defaults.RotationReminder.Duration() != 90*24*time.Hour {
		t.Fatalf("security token defaults = %+v", defaults)
	}

	cfg := DefaultConfig()
	cfg.Server.Security.Tokens.DefaultExpiry = Duration(-time.Hour)
	cfg.Server.Security.Tokens.MaxExpiry = 0
	cfg.Server.Security.Tokens.RotationReminder = Duration(-time.Hour)
	if !cfg.Validate() {
		t.Fatal("Validate() did not report invalid security token policy")
	}
	got := cfg.Server.Security.Tokens
	if got.DefaultExpiry != defaults.DefaultExpiry || got.MaxExpiry != defaults.MaxExpiry || got.RotationReminder != defaults.RotationReminder {
		t.Fatalf("invalid security token policy = %+v, want defaults %+v", got, defaults)
	}

	cfg = DefaultConfig()
	cfg.Server.Security.Tokens.MaxExpiry = Duration(30 * 24 * time.Hour)
	cfg.Server.Security.Tokens.RotationReminder = Duration(90 * 24 * time.Hour)
	cfg.Validate()
	if cfg.Server.Security.Tokens.RotationReminder != cfg.Server.Security.Tokens.MaxExpiry {
		t.Fatalf("rotation reminder = %s, want max expiry %s", cfg.Server.Security.Tokens.RotationReminder, cfg.Server.Security.Tokens.MaxExpiry)
	}
}

func TestValidateOrganizationTokenMaximumExpiry(t *testing.T) {
	defaults := DefaultConfig().Server.Orgs.Tokens.MaxExpiry
	if defaults.Duration() != 365*24*time.Hour {
		t.Fatalf("org token max expiry default = %s, want 365d", defaults)
	}
	for _, value := range []Duration{0, Duration(23 * time.Hour), Duration(10*365*24*time.Hour + time.Hour)} {
		cfg := DefaultConfig()
		cfg.Server.Orgs.Tokens.MaxExpiry = value
		if !cfg.Validate() {
			t.Errorf("Validate() did not report org.tokens.max_expiry=%s", value)
		}
		if got := cfg.Server.Orgs.Tokens.MaxExpiry; got != defaults {
			t.Errorf("org.tokens.max_expiry=%s after validation, want default %s", got, defaults)
		}
	}
	for _, value := range []Duration{Duration(24 * time.Hour), Duration(10 * 365 * 24 * time.Hour)} {
		cfg := DefaultConfig()
		cfg.Server.Orgs.Tokens.MaxExpiry = value
		cfg.Validate()
		if got := cfg.Server.Orgs.Tokens.MaxExpiry; got != value {
			t.Errorf("valid org.tokens.max_expiry=%s became %s", value, got)
		}
	}
}

func TestValidateBackupRetention(t *testing.T) {
	cfg := DefaultConfig()
	want := cfg.Server.Backup.Retention
	cfg.Server.Backup.Retention = BackupRetention{
		MaxBackups:  0,
		KeepWeekly:  -2,
		KeepMonthly: 24,
		KeepYearly:  -1,
	}
	if !cfg.Validate() {
		t.Fatal("Validate() did not report invalid or high backup retention settings")
	}
	got := cfg.Server.Backup.Retention
	if got.MaxBackups != want.MaxBackups || got.KeepWeekly != want.KeepWeekly || got.KeepMonthly != 24 || got.KeepYearly != want.KeepYearly {
		t.Fatalf("backup retention = %+v, want invalid values reset and high monthly value retained", got)
	}
	warnings := strings.Join(cfg.Warnings(), "\n")
	for _, key := range []string{"backup.retention.daily", "backup.retention.weekly", "backup.retention.monthly", "backup.retention.yearly"} {
		if !strings.Contains(warnings, key) {
			t.Errorf("warnings omit %s: %v", key, cfg.Warnings())
		}
	}
}

func TestValidateCaptchaProvider(t *testing.T) {
	c := DefaultConfig()
	c.Server.Pages.Contact.Captcha = "recaptcha"
	if !c.Validate() {
		t.Fatal("missing reCAPTCHA credentials did not trigger a fallback")
	}
	if c.Server.Pages.Contact.Captcha != "simple" {
		t.Fatalf("captcha = %q, want safe simple fallback", c.Server.Pages.Contact.Captcha)
	}
	warnings := strings.Join(c.Warnings(), "\n")
	if !strings.Contains(warnings, "captcha_site_key") || !strings.Contains(warnings, "captcha_secret_key") {
		t.Fatalf("warnings = %v, want missing credential names", c.Warnings())
	}

	c = DefaultConfig()
	c.Server.Pages.Contact.Captcha = "hcaptcha"
	c.Server.Pages.Contact.CaptchaSiteKey = "site-key"
	c.Server.Pages.Contact.CaptchaSecretKey = "secret-key"
	c.Validate()
	for _, warning := range c.Warnings() {
		if strings.Contains(warning, "captcha") {
			t.Fatalf("valid hCaptcha settings produced captcha warning: %s", warning)
		}
	}
}

func TestValidRotate(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"daily", true},
		{"weekly", true},
		{"monthly", true},
		{"yearly", true},
		{"never", true},
		{"50MB", true},
		{"weekly,50MB", true},
		{"WEEKLY,50mb", true},
		{"", false},
		{"hourly", false},
		{"weekly,", false},
		{"weekly,huge", false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := ValidRotate(tt.in); got != tt.want {
				t.Fatalf("ValidRotate(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestValidKeep(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"none", true},
		{"forever", true},
		{"5", true},
		{"30d", true},
		{"4w", true},
		{"6m", true},
		{"", false},
		{"d", false},
		{"5y", false},
		{"many", false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := ValidKeep(tt.in); got != tt.want {
				t.Fatalf("ValidKeep(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestLogRotationInterval(t *testing.T) {
	tests := []struct {
		in    string
		want  time.Duration
		found bool
	}{
		{"daily", 24 * time.Hour, true},
		{"weekly,50MB", 7 * 24 * time.Hour, true},
		{"monthly", 30 * 24 * time.Hour, true},
		{"yearly", 365 * 24 * time.Hour, true},
		{"50MB", 0, false},
		{"never", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, ok := LogRotationInterval(tt.in)
			if ok != tt.found || got != tt.want {
				t.Fatalf("LogRotationInterval(%q) = %v,%v want %v,%v", tt.in, got, ok, tt.want, tt.found)
			}
		})
	}
}

func TestLogRotationSize(t *testing.T) {
	tests := []struct {
		in    string
		want  int64
		found bool
	}{
		{"50MB", 50 * 1024 * 1024, true},
		{"weekly,50MB", 50 * 1024 * 1024, true},
		{"weekly", 0, false},
		{"never", 0, false},
		{"", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, ok := LogRotationSize(tt.in)
			if ok != tt.found || got != tt.want {
				t.Fatalf("LogRotationSize(%q) = %v,%v want %v,%v", tt.in, got, ok, tt.want, tt.found)
			}
		})
	}
}

func TestNormalizeDatabaseDriver(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"sqlite", "sqlite"},
		{"SQLite3", "sqlite"},
		{"sqlite2", "sqlite"},
		{"turso", "libsql"},
		{"libsql", "libsql"},
		{"PostgreSQL", "postgres"},
		{"pgsql", "postgres"},
		{"mariadb", "mysql"},
		{"MySQL", "mysql"},
		{"mssql", "mssql"},
		{"mongo", "mongo"},
		{" oracle ", "oracle"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := NormalizeDatabaseDriver(tt.in); got != tt.want {
				t.Fatalf("NormalizeDatabaseDriver(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizeLibSQLURLMovesTokenAndDropsOptions(t *testing.T) {
	c := DefaultConfig()
	c.Server.Database.URL = "libsql://db.example/redxt?authToken=secret-value&tls=1"
	if !normalizeLibSQLURL(c) {
		t.Fatal("normalization reported no change")
	}
	if c.Server.Database.URL != "libsql://db.example/redxt" || c.Server.Database.Token != "secret-value" {
		t.Fatalf("normalized database config = URL %q token %q", c.Server.Database.URL, c.Server.Database.Token)
	}
	for _, warning := range c.Warnings() {
		if strings.Contains(warning, "secret-value") {
			t.Fatalf("warning leaked token: %q", warning)
		}
	}
}

func TestNormalizeLibSQLURLKeepsExistingToken(t *testing.T) {
	c := DefaultConfig()
	c.Server.Database.Token = "saved-token"
	c.Server.Database.URL = "https://db.example/redxt?jwt=url-token"
	normalizeLibSQLURL(c)
	if c.Server.Database.Token != "saved-token" || c.Server.Database.URL != "https://db.example/redxt" {
		t.Fatalf("existing token was not preserved: URL=%q token=%q", c.Server.Database.URL, c.Server.Database.Token)
	}
}

func TestSessionSecure(t *testing.T) {
	tests := []struct {
		setting string
		overTLS bool
		want    bool
	}{
		{"true", false, true},
		{"false", true, false},
		{"auto", true, true},
		{"auto", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.setting, func(t *testing.T) {
			c := DefaultConfig()
			c.Server.Session.Secure = tt.setting
			if got := c.SessionSecure(tt.overTLS); got != tt.want {
				t.Fatalf("SessionSecure(%v) with %q = %v, want %v", tt.overTLS, tt.setting, got, tt.want)
			}
		})
	}
}

func TestEnsureEncryptionKey(t *testing.T) {
	c := DefaultConfig()
	created, err := EnsureEncryptionKey(c, func() (string, error) { return "generated-key", nil })
	if err != nil {
		t.Fatalf("EnsureEncryptionKey: %v", err)
	}
	if !created {
		t.Fatal("first call did not report the key as created")
	}
	if c.Server.Security.EncryptionKey != "generated-key" {
		t.Fatalf("key = %q, want the generated value", c.Server.Security.EncryptionKey)
	}

	created, err = EnsureEncryptionKey(c, func() (string, error) { return "second-key", nil })
	if err != nil {
		t.Fatalf("EnsureEncryptionKey: %v", err)
	}
	if created {
		t.Fatal("an existing key was regenerated")
	}
	if c.Server.Security.EncryptionKey != "generated-key" {
		t.Fatal("an existing key was overwritten")
	}
}

func TestEnsureEncryptionKeyPropagatesGeneratorError(t *testing.T) {
	sentinel := errors.New("no entropy")
	c := DefaultConfig()
	if _, err := EnsureEncryptionKey(c, func() (string, error) { return "", sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want it to wrap %v", err, sentinel)
	}
	if c.Server.Security.EncryptionKey != "" {
		t.Fatal("a key was stored despite the generator failing")
	}
}

func TestEnsureOperatorToken(t *testing.T) {
	c := DefaultConfig()
	created, err := EnsureOperatorToken(c, func() (string, error) { return "adm_generated", nil })
	if err != nil {
		t.Fatalf("EnsureOperatorToken: %v", err)
	}
	if !created || c.Server.Token != "adm_generated" {
		t.Fatalf("first call = (%v, %q), want (true, generated token)", created, c.Server.Token)
	}
	created, err = EnsureOperatorToken(c, func() (string, error) { return "adm_second", nil })
	if err != nil || created || c.Server.Token != "adm_generated" {
		t.Fatalf("existing token call = (%v, %q, %v), want (false, existing token, nil)", created, c.Server.Token, err)
	}
}

func TestEnsureOperatorTokenPropagatesGeneratorError(t *testing.T) {
	sentinel := errors.New("no entropy")
	c := DefaultConfig()
	if _, err := EnsureOperatorToken(c, func() (string, error) { return "", sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want it to wrap %v", err, sentinel)
	}
	if c.Server.Token != "" {
		t.Fatal("a token was stored despite the generator failing")
	}
}

func TestEnsureMetricsTokens(t *testing.T) {
	c := DefaultConfig()
	c.Server.Metrics.Auth.Tokens.Grafana = "mtr_existing"
	created, err := EnsureMetricsTokens(c, func() (string, error) { return "mtr_generated", nil })
	if err != nil {
		t.Fatalf("EnsureMetricsTokens: %v", err)
	}
	want := []string{"metric.prometheus.token", "metric.loki.status_token"}
	if len(created) != len(want) {
		t.Fatalf("generated keys = %v, want %v", created, want)
	}
	for i := range want {
		if created[i] != want[i] {
			t.Fatalf("generated keys = %v, want %v", created, want)
		}
	}
	if c.Server.Metrics.Auth.Tokens.Prometheus != "mtr_generated" || c.Server.Metrics.Auth.Tokens.Grafana != "mtr_existing" || c.Server.Metrics.Auth.Tokens.Loki != "mtr_generated" {
		t.Fatalf("metrics tokens = %#v", c.Server.Metrics.Auth.Tokens)
	}
}

func TestValidLokiPushURLPolicy(t *testing.T) {
	credentialURL := (&url.URL{
		Scheme: "https",
		User:   url.UserPassword("fixture-user", "fixture-password"),
		Host:   "logs.example.test",
		Path:   "/loki/api/v1/push",
	}).String()
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{name: "public TLS", url: "https://logs.example.test/loki/api/v1/push", want: true},
		{name: "private HTTP", url: "http://10.0.0.4:3100/loki/api/v1/push", want: true},
		{name: "loopback HTTP", url: "http://127.0.0.1:3100/loki/api/v1/push", want: true},
		{name: "public HTTP", url: "http://192.0.2.10/loki/api/v1/push", want: false},
		{name: "wrong path", url: "https://logs.example.test/api/v1/push", want: false},
		{name: "credentials in URL", url: credentialURL, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := ValidLokiPushURL(test.url); got != test.want {
				t.Fatalf("ValidLokiPushURL(%q) = %t, want %t", test.url, got, test.want)
			}
		})
	}
}

func TestValidateRemoteLokiDisablesInvalidConfiguration(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Metrics.Loki.Enabled = true
	cfg.Metrics.Loki.URL = "http://192.0.2.10/loki/api/v1/push"
	cfg.validateRemoteMetrics()
	if cfg.Metrics.Loki.Enabled {
		t.Fatal("public HTTP Loki target stayed enabled")
	}
	cfg.Metrics.Loki = RemoteLoki{Enabled: true, URL: "https://logs.example.test/loki/api/v1/push", Username: "user", Password: "pass", Token: LokiToken{Push: "bearer"}}
	cfg.warnings = nil
	cfg.validateRemoteMetrics()
	if cfg.Metrics.Loki.Enabled {
		t.Fatal("ambiguous bearer and Basic authentication stayed enabled")
	}
}

func TestEnsureContactWebhookSecrets(t *testing.T) {
	c := DefaultConfig()
	c.Contact.Admin.Webhooks = map[string]string{"telegram": "https://example.test/hook"}
	created, err := EnsureContactWebhookSecrets(c, func() (string, error) { return "encoded-random-secret", nil })
	if err != nil {
		t.Fatalf("EnsureContactWebhookSecrets: %v", err)
	}
	if len(created) != 1 || created[0] != "contact.admin.webhooks.telegram_secret" {
		t.Fatalf("created keys = %v", created)
	}
	if c.Contact.Admin.WebhookSecrets["telegram"] != "encoded-random-secret" {
		t.Fatal("generated webhook secret was not stored on its transport")
	}
}

// TestDefaultConfigValidatesClean checks that nothing in the shipped
// defaults is itself rejected by validation. The one expected warning
// is the first-run port selection, which reports the random 64xxx port
// chosen because no port has been configured yet.
func TestDefaultConfigValidatesClean(t *testing.T) {
	c := DefaultConfig()
	c.Validate()
	for _, w := range c.Warnings() {
		if strings.Contains(w, "server.port") {
			continue
		}
		t.Fatalf("defaults produced an unexpected warning: %s", w)
	}
	if c.Server.Port <= 0 {
		t.Fatal("validation left the port unset")
	}
}

func TestValidateLLMSCustomSections(t *testing.T) {
	c := DefaultConfig()
	sections := []LLMSSection{{Title: "valid", Content: "kept"}, {Title: strings.Repeat("x", 81), Content: "invalid"}}
	for i := 0; i < 10; i++ {
		sections = append(sections, LLMSSection{Title: fmt.Sprintf("section %d", i)})
	}
	c.Web.LLMS.CustomSections = sections
	c.Validate()
	if len(c.Web.LLMS.CustomSections) != 9 || c.Web.LLMS.CustomSections[0].Title != "valid" {
		t.Fatalf("validated sections = %+v, want only valid entries within the ten-item input limit", c.Web.LLMS.CustomSections)
	}
	warnings := strings.Join(c.Warnings(), "\n")
	if strings.Count(warnings, "invalid web.llms.custom_sections item") != 3 {
		t.Fatalf("warnings = %q, want one warning for each dropped section", warnings)
	}
}

func TestValidateI18nUsesLocaleRegistry(t *testing.T) {
	c := DefaultConfig()
	c.Server.I18n.Supported = []string{"it", "unknown", "it"}
	c.Server.I18n.DefaultLanguage = "unknown"
	c.Server.I18n.FallbackLanguage = "unsupported"
	c.Validate()

	if c.Server.I18n.DefaultLanguage != i18n.DefaultLanguage {
		t.Errorf("default language = %q, want %q", c.Server.I18n.DefaultLanguage, i18n.DefaultLanguage)
	}
	if c.Server.I18n.FallbackLanguage != i18n.DefaultLanguage {
		t.Errorf("fallback language = %q, want %q", c.Server.I18n.FallbackLanguage, i18n.DefaultLanguage)
	}
	for _, lang := range i18n.RequiredLanguages() {
		if !contains(c.Server.I18n.Supported, lang) {
			t.Errorf("available languages %v omit required locale %q", c.Server.I18n.Supported, lang)
		}
	}
	if contains(c.Server.I18n.Supported, "unknown") || contains(c.Server.I18n.Supported, "unsupported") {
		t.Errorf("available languages contain unregistered locales: %v", c.Server.I18n.Supported)
	}
	count := 0
	for _, lang := range c.Server.I18n.Supported {
		if lang == "it" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("Italian appears %d times in available languages, want once: %v", count, c.Server.I18n.Supported)
	}
}

func TestValidateI18nEmptyListDefaultsToEveryEmbeddedLocale(t *testing.T) {
	c := DefaultConfig()
	c.Server.I18n.Supported = nil
	c.Validate()

	got := c.Server.I18n.Supported
	want := i18n.Supported()
	if len(got) != len(want) {
		t.Fatalf("available languages = %v, want every embedded locale %v", got, want)
	}
	for index, lang := range want {
		if got[index] != lang {
			t.Errorf("available languages = %v, want %v", got, want)
			break
		}
	}
}

func TestValidateAcceptsApacheCommonAccessFormat(t *testing.T) {
	c := DefaultConfig()
	c.Logs.Access.Format = "apache_common"
	c.Validate()
	if c.Logs.Access.Format != "apache_common" {
		t.Fatalf("access format = %q, want apache_common", c.Logs.Access.Format)
	}
}

func TestValidateWarnsAndReplaces(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		check  func(*testing.T, *Config)
	}{
		{
			name:   "unknown log level",
			mutate: func(c *Config) { c.Logs.Level = "chatty" },
			check: func(t *testing.T, c *Config) {
				if c.Logs.Level != DefaultConfig().Logs.Level {
					t.Fatalf("level = %q, want the default", c.Logs.Level)
				}
			},
		},
		{
			name:   "unknown access log format",
			mutate: func(c *Config) { c.Logs.Access.Format = "w3c" },
			check: func(t *testing.T, c *Config) {
				if c.Logs.Access.Format != DefaultConfig().Logs.Access.Format {
					t.Fatalf("format = %q, want the default", c.Logs.Access.Format)
				}
			},
		},
		{
			name:   "audit format is forced to OCSF",
			mutate: func(c *Config) { c.Logs.Audit.Format = "text" },
			check: func(t *testing.T, c *Config) {
				if c.Logs.Audit.Format != "ocsf" {
					t.Fatalf("audit format = %q, want ocsf", c.Logs.Audit.Format)
				}
			},
		},
		{
			name:   "log filename may not carry a path",
			mutate: func(c *Config) { c.Logs.Server.Filename = "../../etc/passwd" },
			check: func(t *testing.T, c *Config) {
				if c.Logs.Server.Filename != DefaultConfig().Logs.Server.Filename {
					t.Fatalf("filename = %q, want the default", c.Logs.Server.Filename)
				}
			},
		},
		{
			name:   "invalid rotation policy",
			mutate: func(c *Config) { c.Logs.Rotate = "hourly" },
			check: func(t *testing.T, c *Config) {
				if !ValidRotate(c.Logs.Rotate) {
					t.Fatalf("rotate = %q, want a valid policy", c.Logs.Rotate)
				}
			},
		},
		{
			name:   "invalid retention policy",
			mutate: func(c *Config) { c.Logs.Keep = "always" },
			check: func(t *testing.T, c *Config) {
				if !ValidKeep(c.Logs.Keep) {
					t.Fatalf("keep = %q, want a valid policy", c.Logs.Keep)
				}
			},
		},
		{
			name:   "unknown database driver",
			mutate: func(c *Config) { c.Server.Database.Type = "oracle" },
			check: func(t *testing.T, c *Config) {
				if c.Server.Database.Type != "sqlite" {
					t.Fatalf("driver = %q, want sqlite", c.Server.Database.Type)
				}
			},
		},
		{
			name:   "MongoDB is not a standard schema driver",
			mutate: func(c *Config) { c.Server.Database.Type = "mongodb" },
			check: func(t *testing.T, c *Config) {
				if c.Server.Database.Type != "sqlite" {
					t.Fatalf("driver = %q, want sqlite", c.Server.Database.Type)
				}
			},
		},
		{
			name:   "idle connections are clamped to open connections",
			mutate: func(c *Config) { c.Server.Database.MaxOpenConns = 4; c.Server.Database.MaxIdleConns = 40 },
			check: func(t *testing.T, c *Config) {
				if c.Server.Database.MaxIdleConns > c.Server.Database.MaxOpenConns {
					t.Fatalf("max_idle_conns %d exceeds max_open_conns %d", c.Server.Database.MaxIdleConns, c.Server.Database.MaxOpenConns)
				}
			},
		},
		{
			name:   "unknown cache type",
			mutate: func(c *Config) { c.Server.Cache.Type = "memcached" },
			check: func(t *testing.T, c *Config) {
				if c.Server.Cache.Type != DefaultConfig().Server.Cache.Type {
					t.Fatalf("cache type = %q, want the default", c.Server.Cache.Type)
				}
			},
		},
		{
			name:   "min idle is clamped to pool size",
			mutate: func(c *Config) { c.Server.Cache.PoolSize = 4; c.Server.Cache.MinIdle = 40 },
			check: func(t *testing.T, c *Config) {
				if c.Server.Cache.MinIdle > c.Server.Cache.PoolSize {
					t.Fatalf("min_idle %d exceeds pool_size %d", c.Server.Cache.MinIdle, c.Server.Cache.PoolSize)
				}
			},
		},
		{
			name:   "default language is added to the supported list",
			mutate: func(c *Config) { c.Server.I18n.DefaultLanguage = "de"; c.Server.I18n.Supported = []string{"en", "fr"} },
			check: func(t *testing.T, c *Config) {
				if !contains(c.Server.I18n.Supported, "de") {
					t.Fatalf("supported = %v, want it to include the default language", c.Server.I18n.Supported)
				}
			},
		},
		{
			name:   "session idle timeout is clamped to max age",
			mutate: func(c *Config) { c.Server.Session.Admin.IdleTimeout = Duration(365 * 24 * time.Hour) },
			check: func(t *testing.T, c *Config) {
				if c.Server.Session.Admin.IdleTimeout > c.Server.Session.Admin.MaxAge {
					t.Fatalf("idle_timeout %v exceeds max_age %v", c.Server.Session.Admin.IdleTimeout, c.Server.Session.Admin.MaxAge)
				}
			},
		},
		{
			name:   "non positive read timeout",
			mutate: func(c *Config) { c.Limit.Timeout.Read = 0 },
			check: func(t *testing.T, c *Config) {
				if c.Limit.Timeout.Read <= 0 {
					t.Fatal("read_timeout was left non positive")
				}
			},
		},
		{
			name:   "compression level out of range",
			mutate: func(c *Config) { c.Server.Compression.Level = 42 },
			check: func(t *testing.T, c *Config) {
				if c.Server.Compression.Level < 1 || c.Server.Compression.Level > 9 {
					t.Fatalf("level = %d, want 1 to 9", c.Server.Compression.Level)
				}
			},
		},
		{
			name:   "rate limit bucket with a non positive request count",
			mutate: func(c *Config) { c.Limit.Rate.Read.Requests = 0 },
			check: func(t *testing.T, c *Config) {
				if c.Limit.Rate.Read.Requests != 120 {
					t.Fatalf("read request count = %d, want default 120", c.Limit.Rate.Read.Requests)
				}
			},
		},
		{
			name:   "invalid same site value",
			mutate: func(c *Config) { c.Server.Session.SameSite = "sideways" },
			check: func(t *testing.T, c *Config) {
				if c.Server.Session.SameSite != DefaultConfig().Server.Session.SameSite {
					t.Fatalf("same_site = %q, want the default", c.Server.Session.SameSite)
				}
			},
		},
		{
			name:   "unparseable trusted proxy is dropped",
			mutate: func(c *Config) { c.Server.TrustedProxies.Additional = []string{"10.0.0.0/8", "not a proxy!!"} },
			check: func(t *testing.T, c *Config) {
				if len(c.Server.TrustedProxies.Additional) != 1 || c.Server.TrustedProxies.Additional[0] != "10.0.0.0/8" {
					t.Fatalf("trusted proxies = %v, want only the valid entry", c.Server.TrustedProxies.Additional)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := DefaultConfig()
			// A configured port keeps the first-run port-selection
			// warning out of the way, so the only warning that can
			// appear is the one this case is asserting on.
			c.Server.Port = 8053
			tt.mutate(c)
			c.Validate()
			if len(c.Warnings()) == 0 {
				t.Fatal("invalid setting produced no warning")
			}
			tt.check(t, c)
		})
	}
}

// TestValidateCanonicalizesDriverAlias checks that an accepted alias
// spelling is rewritten silently. Only a genuinely unusable value is
// worth warning about.
func TestValidateCanonicalizesDriverAlias(t *testing.T) {
	c := DefaultConfig()
	c.Server.Port = 8053
	c.Server.Database.Type = "mariadb"
	c.Validate()
	if c.Server.Database.Type != "mysql" {
		t.Fatalf("driver = %q, want mysql", c.Server.Database.Type)
	}
	if len(c.Warnings()) != 0 {
		t.Fatalf("alias canonicalization warned: %v", c.Warnings())
	}
}

func TestValidateNeverFailsStartup(t *testing.T) {
	c := &Config{}
	c.Logs.Level = "\x00"
	c.Server.Database.Type = "!!"
	c.Server.Cache.Type = "??"
	c.Server.Session.SameSite = "??"
	c.Validate()
	def := DefaultConfig()
	if c.Logs.Level != def.Logs.Level {
		t.Fatalf("level = %q, want the default", c.Logs.Level)
	}
	if c.Server.Database.Type != def.Server.Database.Type {
		t.Fatalf("driver = %q, want the default", c.Server.Database.Type)
	}
	if c.Server.Cache.Type != def.Server.Cache.Type {
		t.Fatalf("cache type = %q, want the default", c.Server.Cache.Type)
	}
	if c.Server.Limits.ReadTimeout <= 0 {
		t.Fatal("zero-value limits were not repaired")
	}
}

func TestActiveRequestLimitUsesOptionalCPUScaledDefault(t *testing.T) {
	if got := defaultActiveRequestLimit(1); got != 64 {
		t.Fatalf("one CPU active request default = %d, want 64", got)
	}
	if got := defaultActiveRequestLimit(0); got != 32 {
		t.Fatalf("minimum active request default = %d, want 32", got)
	}
	if got := defaultActiveRequestLimit(100); got != 4096 {
		t.Fatalf("maximum active request default = %d, want 4096", got)
	}
	c := DefaultConfig()
	if c.Limit.MaxActiveRequests != nil {
		t.Fatal("default config must omit the optional active request override")
	}
	c.Validate()
	for _, warning := range c.Warnings() {
		if strings.Contains(warning, "limit.max_active_requests") {
			t.Fatalf("omitted active request override warned: %v", c.Warnings())
		}
	}
	if c.ActiveRequestLimit() != DefaultMaxActiveRequests() {
		t.Fatalf("active request limit = %d, want CPU default %d", c.ActiveRequestLimit(), DefaultMaxActiveRequests())
	}
}

func TestValidateInvalidActiveRequestLimitFallsBackWithoutPersistingOverride(t *testing.T) {
	c := DefaultConfig()
	invalid := 65537
	c.Limit.MaxActiveRequests = &invalid
	if !c.Validate() {
		t.Fatal("invalid active request override produced no warning")
	}
	if c.Limit.MaxActiveRequests != nil || c.ActiveRequestLimit() != DefaultMaxActiveRequests() {
		t.Fatalf("invalid override survived validation: %+v, effective %d", c.Limit.MaxActiveRequests, c.ActiveRequestLimit())
	}
}

func TestValidateRestoreLimits(t *testing.T) {
	defaults := DefaultConfig().Server.Restore
	if defaults.MaxArchiveSize != 20<<30 || defaults.MaxExpandedSize != 50<<30 || defaults.MaxFiles != 1000000 || defaults.MaxPathLength != 4096 {
		t.Fatalf("restore defaults = %+v", defaults)
	}
	c := DefaultConfig()
	c.Server.Restore.MaxArchiveSize = -1
	c.Server.Restore.MaxExpandedSize = 0
	c.Server.Restore.MaxFiles = -1
	c.Server.Restore.MaxPathLength = 0
	if !c.Validate() {
		t.Fatal("Validate() did not report invalid restore limits")
	}
	if c.Server.Restore != defaults {
		t.Fatalf("invalid restore limits = %+v, want defaults %+v", c.Server.Restore, defaults)
	}
}

func TestBackupEncryptionFollowsPasswordAndCompliance(t *testing.T) {
	defaults := DefaultConfig()
	if defaults.Server.Backup.Encryption.Enabled {
		t.Fatal("backup encryption must be optional when no password or compliance mode is configured")
	}
	tests := []struct {
		name       string
		password   string
		compliance bool
		want       bool
	}{
		{name: "no password", want: false},
		{name: "password set", password: "backup-key-material", want: true},
		{name: "compliance requires encryption", compliance: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Server.Backup.Encryption.Password = tt.password
			cfg.Server.Backup.Compliance.Enabled = tt.compliance
			cfg.Validate()
			if got := cfg.Server.Backup.Encryption.Enabled; got != tt.want {
				t.Fatalf("encryption enabled = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestRandomUnusedPortIsUsable checks the documented contract rather
// than a fixed range: the 64xxx range is preferred, but a fully
// occupied range legitimately falls back to a kernel-assigned port so
// that startup still succeeds.
func TestRandomUnusedPortIsUsable(t *testing.T) {
	for i := 0; i < 5; i++ {
		port := RandomUnusedPort()
		if port < 1 || port > 65535 {
			t.Fatalf("RandomUnusedPort() = %d, want a usable TCP port", port)
		}
	}
}

func TestValidateCacheURLSelectsDriverAndRejectsUnknownSchemes(t *testing.T) {
	t.Run("unix URL selects Valkey", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Server.Cache.URL = "unix:///run/valkey/valkey.sock?db=0"
		cfg.Validate()
		if cfg.Server.Cache.Type != "valkey" {
			t.Fatalf("cache type = %q, want valkey", cfg.Server.Cache.Type)
		}
	})
	t.Run("unknown URL falls back", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Server.Cache.URL = "memcached://cache.example.test"
		cfg.Validate()
		if cfg.Server.Cache.URL != "" || cfg.Server.Cache.Type != "memory" {
			t.Fatalf("cache config = URL %q, type %q; want empty URL and memory", cfg.Server.Cache.URL, cfg.Server.Cache.Type)
		}
		if len(cfg.Warnings()) == 0 {
			t.Fatal("invalid cache URL was not reported")
		}
	})
	t.Run("none disables URL", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Server.Cache.Type = "none"
		cfg.Server.Cache.URL = "redis://cache.example.test"
		cfg.Validate()
		if cfg.Server.Cache.URL != "" || cfg.Server.Cache.Type != "none" {
			t.Fatalf("cache config = URL %q, type %q; want empty URL and none", cfg.Server.Cache.URL, cfg.Server.Cache.Type)
		}
	})
}

func TestValidateCacheClusterNodesEnableClusterMode(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Cache.Type = "valkey"
	cfg.Server.Cache.ClusterNodes = []string{"cache-a.example.test:6379", "cache-b.example.test:6379"}
	cfg.Validate()
	if !cfg.Server.Cache.Cluster {
		t.Fatal("cache cluster nodes did not enable cluster mode")
	}
}
