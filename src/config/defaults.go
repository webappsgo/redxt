package config

import (
	"reflect"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/paths"
)

const (
	// DefaultReadHeaderTimeout is the fixed request-header receive limit.
	DefaultReadHeaderTimeout = 10 * time.Second
	// DefaultTransferStallTimeout is the fixed pause limit for transfers.
	DefaultTransferStallTimeout = 60 * time.Second
	// DefaultTransfersPerClient is the fixed concurrent transfer cap per client.
	DefaultTransfersPerClient = 8
)

// Default application identity. These are the first-run values for
// branding.title and branding.tagline.
const (
	DefaultApplicationName    = "redxt"
	DefaultApplicationTagline = "The Complete DNS Server"
)

// Default routing segments. AI.md PART 14 fixes the API version prefix
// and PART 17 fixes the admin panel path; both stay configurable.
const (
	DefaultAPIVersion = "v1"
	DefaultAdminPath  = "administration"
)

// DefaultMode is the persisted application mode on a fresh install.
// PART 6 makes production the default and forbids implying debug.
const DefaultMode = "production"

// ValidModes are the values `--maintenance mode` accepts and the only
// values server.mode may hold. Persisting debug is an explicit opt-in.
var ValidModes = []string{"production", "development", "debug"}

// DefaultHSTSMaxAge is the two-year max-age AI.md PART 15 requires on
// the Strict-Transport-Security header.
const DefaultHSTSMaxAge = 63072000

// Registration and organization creation modes. AI.md PART 34 lists open
// as the spec-wide default; IDEA.md sets redxt to invite, and a project
// decision in IDEA.md outranks the generic spec default.
const (
	DefaultRegistrationMode = "invite"
	DefaultOrgCreationMode  = "open"
)

// Regular User account defaults per AI.md PART 34.
const (
	DefaultInviteExpirationDays = 7
	DefaultPasswordMinLength    = 8
	DefaultMaxTokensPerUser     = 10
	DefaultTokenExpirationDays  = 0
)

// DefaultMCPHelp explains the real DNS zone tools currently exposed by redxt.
const DefaultMCPHelp = `## DNS zone workflows

Use orgs.list to find an organization, then orgs.zones.list to inspect its zones. orgs.zones.read returns one zone, and orgs.zones.dnssec.read plus orgs.zones.dnssec.keys.list report its DNSSEC state and public key metadata. orgs.zones.export returns a BIND, JSON, or CSV export.

Example prompts:
- List the zones in an organization I select and report their statuses.
- Check DNSSEC status and public key metadata for the zones in my selected organization.
- Export a zone I select as BIND.

Zone creation and import tools return one-time ownership challenges. Review changes before using write tools, and publish the returned DNS TXT challenge before activating a zone. This project exposes tools only; it defines no MCP resources or prompts.`

// DefaultOrgMemberRole is the role a newly added organization member
// receives. IDEA.md makes viewer the least-privilege starting point.
const DefaultOrgMemberRole = "viewer"

// Profile visibility values shared by user and organization profiles.
const (
	VisibilityPublic  = "public"
	VisibilityPrivate = "private"
)

// DefaultReservedDomains lists the custom domains AI.md PART 36 refuses
// to let anyone claim.
var DefaultReservedDomains = []string{
	"localhost",
	"*.local",
	"*.test",
	"*.example",
	"*.invalid",
}

// DefaultBlockedDomainPatterns lists the regular expressions a custom
// domain must not match, per AI.md PART 36.
var DefaultBlockedDomainPatterns = []string{
	`.*\.(gov|mil|edu)$`,
}

// defaultPortRangeLow and defaultPortRangeHigh bound the random
// first-run port selection described in AI.md PART 5, Port Rules.
const (
	defaultPortRangeLow  = 64000
	defaultPortRangeHigh = 64999
)

// DefaultCompressionTypes lists the MIME types compressed by default,
// per AI.md PART 12 "Response Compression".
var DefaultCompressionTypes = []string{
	"text/html",
	"text/css",
	"text/javascript",
	"application/json",
	"application/xml",
}

// DefaultConfig returns a Config populated entirely with the
// documented defaults from AI.md PART 11 and PART 12. Load starts
// from this value and overlays the file on top, so any key absent
// from server.yml keeps its default without needing a zero check.
func DefaultConfig() *Config {
	cfg := &Config{
		I2P: DefaultI2PConfig(),
		Tor: DefaultTorConfig(),
		Data: Data{
			CVE:   CVEData{URL: "https://nvd.nist.gov/feeds/json/cve/2.0"},
			Trivy: TrivyData{URL: "ghcr.io/aquasecurity/trivy-db:2", Source: "ghcr.io/aquasecurity/trivy-db:2"},
		},
		pendingRestartMu: &sync.RWMutex{},
		Web: Web{
			CORS: "*",
			LLMS: LLMS{IncludeEndpoints: true, CustomSections: []LLMSSection{}},
			UI:   WebUI{Theme: "dark"},
			Robots: Robots{
				Allow: []string{"/", "/api"},
				Deny:  []string{},
			},
			Security: WebSecurity{
				ReportURL:  "https://github.com/" + paths.ProjectOrg() + "/" + paths.ProjectName() + "/security/advisories/new",
				Keyservers: []string{"keys.openpgp.org"},
			},
			HSTS: HSTS{
				Enabled:           true,
				MaxAge:            DefaultHSTSMaxAge,
				IncludeSubdomains: true,
				Preload:           true,
			},
			CSP:     CSP{Mode: "enforce", ReportsEnabled: true, ReportsSampleRate: 1},
			Reports: WebReports{RateLimitPerMinute: 60, RateLimitPerIPBurst: 10},
			Headers: WebHeaders{
				ClearSiteDataOnLogout:            true,
				ClearSiteDataOnAccountDelete:     true,
				ClearSiteDataOnConsentWithdrawal: true,
				ClearSiteDataExecutionContexts:   false,
				HonorGPC:                         true,
				ServerTimingInDebugOnly:          true,
				NELEnabled:                       true,
				NELMaxAgeSeconds:                 2592000,
				NELIncludeSubdomains:             true,
				NELSampleRate:                    1.0,
			},
		},
		Limit: LimitSettings{
			Rate: LimitRate{
				Read: LimitRequestCount{Requests: 120}, Write: LimitRequestCount{Requests: 10},
				Health: LimitRequestCount{Requests: 120}, TokenOps: LimitRequestCount{Requests: 10},
				AuthFailures: AuthFailureLimit{PerIP: 5}, Upload: LimitRequestCount{Requests: 10},
				PerClientMax: 240,
			},
			MaxBodySize: ByteSize(10 << 20),
			Timeout:     LimitTimeout{Read: Duration(30 * time.Second), Write: Duration(30 * time.Second)},
		},
		DNS: DNS{
			Enabled:               true,
			Port:                  53,
			QueryLogRetentionDays: 30,
			Dnstap:                DNSDnstap{Socket: "dnstap.sock"},
			Forwarders: DNSForwarderPair{
				Primary:   DNSForwarder{Profile: "cloudflare-standard", Transport: "udp"},
				Secondary: DNSForwarder{Profile: "google", Transport: "udp"},
			},
			Recursion: DNSRecursion{
				AllowedCIDRs: []string{},
			},
			DoT: DoT{
				Enabled: true,
				Port:    853,
			},
			DoQ: DoQ{
				Enabled: true,
				Port:    853,
			},
		},
		DHCPv4: DHCP{Enabled: true, Port: 67},
		DHCPv6: DHCP{Enabled: true, Port: 547},
		TFTP: TFTP{
			Enabled: true,
			Port:    69,
		},
		Logs: Logs{
			Level: "", Rotate: "weekly,50MB", Keep: "0", Compress: true,
			Protocol: DefaultProtocolLogs(),
			Access:   AccessLog{LogFile: LogFile{Filename: "access.log"}, Format: "apache", Rotate: "monthly"},
			Server:   LogFile{Filename: "server.log", Format: "text", Rotate: "weekly,50MB", Keep: "0"},
			Error:    LogFile{Filename: "error.log", Format: "text", Rotate: "weekly,50MB", Keep: "0"},
			Audit:    AuditLog{Enabled: true, LogFile: LogFile{Filename: "audit.log"}, Format: "ocsf", Rotate: "daily", Keep: "0", IncludeUserAgent: true},
			Security: SecurityLog{LogFile: LogFile{Filename: "security.log", Rotate: "weekly,50MB", Keep: "0"}, Format: "fail2ban"},
			Debug:    DebugLog{LogFile: LogFile{Filename: "debug.log", Format: "text", Rotate: "weekly,50MB", Keep: "0"}},
			Syslog:   SyslogLog{Transport: "udp", AppName: "redxt", Facility: "user", TLSVerifyPeer: true, TLS: SyslogTLSSettings{Verify: true}},
		},
		Terminal: Output{Color: "auto"},
		Metrics: RemoteMetrics{
			Enabled:         true,
			RootAlias:       true,
			Root:            MetricsRoot{Enabled: true},
			IncludeSystem:   true,
			IncludeRuntime:  true,
			DurationBuckets: append([]float64(nil), DefaultMetricsDurationBuckets...),
			SizeBuckets:     append([]float64(nil), DefaultMetricsSizeBuckets...),
		},
		Server: Server{
			PXE:                PXEConfig{MaxUploadBytes: ByteSize(8 << 30)},
			Mode:               DefaultMode,
			SpecVersion:        InstallSpecVersion(),
			PIDFile:            true,
			Listen:             "::",
			Port:               0,
			BaseURL:            "/",
			ApplicationName:    DefaultApplicationName,
			ApplicationTagline: DefaultApplicationTagline,
			Branding:           Branding{Title: DefaultApplicationName, Theme: "dark"},
			AdminPath:          DefaultAdminPath,
			APIVersion:         DefaultAPIVersion,
			SEO: SEO{
				TitleSeparator: " - ",
				OpenGraph:      OpenGraph{Enabled: true, Type: "website"},
				Twitter:        TwitterCard{Enabled: true, Card: "summary_large_image"},
				Sitemap:        Sitemap{MaxURLs: 50000},
				Feed:           Feed{MaxItems: 50},
			},
			Auth: ExternalAuth{PartialSessionTTL: Duration(5 * time.Minute)},
			Contact: Contact{
				Admin:      ContactRole{Email: "webmaster@{fqdn}"},
				Security:   ContactRole{Email: "security@{fqdn}"},
				Abuse:      ContactRole{Email: "abuse@{fqdn}"},
				Postmaster: ContactRole{Email: "postmaster@{fqdn}"},
			},

			SSL: SSL{
				Enabled:    false,
				MinVersion: "TLS1.2",
				LetsEncrypt: LetsEncrypt{
					Enabled:   false,
					Challenge: "http-01",
					Staging:   false,
				},
			},

			Limits: Limits{
				MaxBodySize:  ByteSize(10 << 20),
				ReadTimeout:  Duration(30 * time.Second),
				WriteTimeout: Duration(30 * time.Second),
				IdleTimeout:  Duration(120 * time.Second),
			},

			Compression: Compression{
				Enabled: true,
				Level:   5,
				Types:   append([]string(nil), DefaultCompressionTypes...),
			},

			TrustedProxies: TrustedProxies{
				Additional: []string{},
			},

			Session: Session{
				Admin: SessionScope{
					CookieName:  "admin_session",
					MaxAge:      Duration(30 * 24 * time.Hour),
					IdleTimeout: Duration(24 * time.Hour),
				},
				User: SessionScope{
					CookieName:  "user_session",
					MaxAge:      Duration(7 * 24 * time.Hour),
					IdleTimeout: Duration(24 * time.Hour),
				},
				ExtendOnActivity: true,
				Secure:           "auto",
				HTTPOnly:         true,
				SameSite:         "strict",
			},

			RateLimit: RateLimit{
				Read:        RateBucket{Requests: 120, Window: Duration(60 * time.Second)},
				Write:       RateBucket{Requests: 10, Window: Duration(60 * time.Second)},
				Health:      RateBucket{Requests: 120, Window: Duration(60 * time.Second)},
				GlobalBurst: 240,
				Auth: AuthRateLimit{
					Login:         RateBucket{Requests: 5, Window: Duration(900 * time.Second)},
					PasswordReset: RateBucket{Requests: 3, Window: Duration(3600 * time.Second)},
					Registration:  RateBucket{Requests: 5, Window: Duration(3600 * time.Second)},
				},
			},

			I18n: I18n{
				Enabled:          true,
				DefaultLanguage:  "en",
				Supported:        i18n.Supported(),
				FallbackLanguage: "en",
				CookieName:       "lang",
				CookieMaxAge:     Duration(365 * 24 * time.Hour),
			},

			Cache: Cache{
				Type:          "memory",
				Host:          "localhost",
				Port:          6379,
				DB:            0,
				ClusterNodes:  []string{},
				TLSSkipVerify: true,
				PoolSize:      10,
				MinIdle:       2,
				Timeout:       Duration(5 * time.Second),
				Prefix:        DefaultApplicationName + ":",
				TTL:           Duration(time.Hour),
				Cluster:       false,
			},

			Cluster: ClusterConfig{PruneAfter: ClusterPruneDuration(time.Hour)},

			Database: Database{
				Type:            "sqlite",
				SSLMode:         "",
				MaxOpenConns:    25,
				MaxIdleConns:    5,
				ConnMaxLifetime: Duration(5 * time.Minute),
				ConnMaxIdleTime: Duration(time.Minute),
			},

			Security: Security{
				EncryptionKeyVersion: 1,
				Allowlist:            []AllowlistEntry{},
				Blocklists: SecurityBlocklists{
					Enabled: true, AutoUpdate: true, Action: "reject", LogBlocked: true,
					ExtraSources: []SecurityBlocklistSource{},
				},
				IPBlock: SecurityIPBlock{
					Enabled: true, Escalation: true, FirstDuration: Duration(time.Hour),
					MaxDuration: Duration(7 * 24 * time.Hour), HistoryRetentionDays: 90,
				},
				Reports:  SecurityReports{Retention: RetentionDuration(365 * 24 * time.Hour)},
				Password: PasswordPolicy{MinLength: 8},
				MFA:      MFAPolicy{Methods: []string{"totp", "passkey"}},
				AccountLockout: AccountLockout{
					Soft:      AccountLockoutTier{Attempts: 5, Duration: Duration(15 * time.Minute)},
					Hard:      AccountLockoutTier{Attempts: 10, Duration: Duration(time.Hour)},
					Permanent: PermanentAccountLockout{Attempts: 15},
				},
				Tokens: SecurityTokens{
					DefaultExpiry:    0,
					MaxExpiry:        Duration(365 * 24 * time.Hour),
					RotationReminder: Duration(90 * 24 * time.Hour),
				},
			},

			Healthz: Healthz{
				Root: HealthzRoot{
					Enabled: false,
				},
			},

			Users: Users{
				Enabled: true,
				Registration: Registration{
					Mode:                     DefaultRegistrationMode,
					RequireEmailVerification: true,
					InviteExpirationDays:     DefaultInviteExpirationDays,
				},
				Auth: UserAuth{
					SessionDuration:          Duration(7 * 24 * time.Hour),
					Allow2FA:                 true,
					PasswordMinLength:        DefaultPasswordMinLength,
					PasswordRequireUppercase: true,
					PasswordRequireLowercase: true,
					PasswordRequireNumber:    true,
				},
				Tokens: UserTokens{
					Enabled:        true,
					MaxPerUser:     DefaultMaxTokensPerUser,
					ExpirationDays: DefaultTokenExpirationDays,
				},
				Profile: UserProfile{
					DefaultVisibility: VisibilityPublic,
					AllowBio:          true,
					AllowWebsite:      true,
					AllowLocation:     true,
					AllowAvatar:       true,
				},
			},

			Orgs: Orgs{
				Enabled: true,
				Creation: OrgCreation{
					Mode: DefaultOrgCreationMode,
				},
				Profile: OrgProfile{
					DefaultVisibility: VisibilityPublic,
				},
				Members: OrgMembers{
					DefaultRole:  DefaultOrgMemberRole,
					AllowInvites: true,
				},
				Tokens: OrgTokens{
					MaxExpiry: Duration(365 * 24 * time.Hour),
				},
			},

			Features: Features{
				DDNS: DDNSProvider{
					ParentZones:     []string{},
					MaxHostsPerUser: 0,
				},
				CustomDomains: CustomDomains{
					MaxDomainsPerUser: 5,
					MaxDomainsPerOrg:  20,
					RequireSSL:        true,
					AllowApex:         true,
					AllowSubdomain:    true,
					AllowWildcard:     false,
					VerificationTTL:   Duration(24 * time.Hour),
					Reserved:          append([]string(nil), DefaultReservedDomains...),
					BlockedPatterns:   append([]string(nil), DefaultBlockedDomainPatterns...),
				},
			},

			Notifications: Notifications{
				RetentionDays: 30,
				DatabaseError: DatabaseErrorNotification{Enabled: true, Failures: 3, Repeat: Duration(24 * time.Hour)},
				DiskLow:       DiskLowNotification{Enabled: true, ThresholdPercent: 85, Repeat: Duration(24 * time.Hour)},
				WebUI: NotificationsWebUI{
					Position:        DefaultNotificationPosition,
					Duration:        Duration(3 * time.Second),
					WarningDuration: Duration(5 * time.Second),
				},
				Email: NotificationsEmail{
					SMTP: SMTPConfig{
						Port: DefaultSMTPPort,
						TLS:  "auto",
					},
					Events: defaultNotificationEvents(),
				},
			},

			Scheduler: Scheduler{
				Timezone:      DefaultSchedulerTimezone,
				CatchUpWindow: Duration(time.Hour),
				Tasks:         defaultSchedulerTasks(),
			},

			GeoIP: GeoIP{
				DenyCountries:       []string{},
				AllowCountries:      []string{},
				UnknownBehavior:     "allow",
				TorBehavior:         "allow",
				ContentRestrictions: map[string][]string{},
				Presets:             map[string][]string{},
			},

			Metrics: Metrics{
				Enabled: true,
				Root: MetricsRoot{
					Enabled: true,
				},
				Auth: MetricsAuth{
					AllowUnauthenticated: false,
				},
				IncludeSystem:   true,
				IncludeRuntime:  true,
				DurationBuckets: append([]float64(nil), DefaultMetricsDurationBuckets...),
				SizeBuckets:     append([]float64(nil), DefaultMetricsSizeBuckets...),
			},

			Backup: Backup{
				Encryption: BackupEncryption{
					Enabled: false,
				},
				Compliance: BackupCompliance{
					Enabled: false,
				},
				Retention: BackupRetention{
					MaxBackups:   1,
					MaxTotalSize: "10%",
				},
				DiskThreshold: DefaultBackupDiskThreshold,
			},
			Restore: Restore{
				MaxArchiveSize:  20 << 30,
				MaxExpandedSize: 50 << 30,
				MaxFiles:        1000000,
				MaxPathLength:   4096,
			},
			Update: Update{
				Branch:      DefaultUpdateBranch,
				AutoInstall: false,
				DeferDays:   0,
			},
			Maintenance: Maintenance{
				SelfHealing: SelfHealing{RetryInterval: Duration(30 * time.Second)},
				Cleanup:     MaintenanceCleanup{DiskThreshold: 90, LogRetentionDays: 7},
				Notify:      MaintenanceNotify{OnEnter: true, OnExit: true},
			},
			Pages: Pages{
				Contact: ContactPage{
					Enabled: true, Captcha: "simple",
					Antispam: ContactAntispam{
						Honeypot: true, MinFillSeconds: 3, MaxAgeSeconds: 43200,
						PerIP: 5, PerEmail: 3, Global: 60, Window: Duration(time.Hour),
						MaxLinks: 10, RejectMarkup: true, Strikes: 3, BanHours: 24,
						ReviewMinSeconds: 2, ReviewMaxSeconds: 900, DuplicateWindowHours: 24,
					},
					SuccessMessage: "Thank you for your message. We'll respond soon.",
				},
				Help: HelpPages{MCP: DefaultMCPHelp},
			},
			Privacy: defaultPrivacyConfig(),
		},
		Maps: Maps{
			Provider:    "openstreetmap",
			TileURL:     "https://tile.openstreetmap.org/{z}/{x}/{y}.png",
			Attribution: "© OpenStreetMap contributors",
			GeocoderURL: "https://nominatim.openstreetmap.org",
		},
	}
	cfg.syncCanonicalFromDatabase()
	cfg.syncOverlayToServer()
	cfg.syncTerminalToServer()
	cfg.syncConfigRootsFromServer()
	baseline := cloneConfigValue(reflect.ValueOf(cfg).Elem()).Interface().(Config)
	baseline.snapshot = nil
	cfg.snapshot = &baseline
	return cfg
}

func defaultPrivacyConfig() Privacy {
	return Privacy{
		Data: PrivacyData{
			StoredOnServer: true,
			Sharing: []SharingCondition{
				{Condition: "analytics", When: "Tracking configured (analytics.provider set) AND user consents", Data: "Anonymized: page views, browser type, country"},
				{Condition: "email", When: "SMTP configured for sending emails", Data: "Email address, message content"},
				{Condition: "user_initiated", When: "User explicitly shares content (social buttons, exports)", Data: "Whatever user chooses to share"},
			},
		},
		Retention: PrivacyRetention{
			Period:            "Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months.",
			ExportAvailable:   true,
			DeletionAvailable: true,
		},
		Consent: PrivacyConsent{
			ShowUntilAcknowledged: true,
			Message:               "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold.",
			MessageIfSold:         "In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy.",
			PolicyText:            "Privacy Policy",
			PolicyURL:             "/server/privacy",
			PolicyVersion:         "1",
			ButtonsDecline:        "Decline",
			ButtonsAccept:         "I Agree",
			ShowPreferences:       true,
			PreferencesText:       "Manage Preferences",
		},
		Cookies:    PrivacyCookies{PreferencesEnabled: true, AnalyticsEnabled: true},
		ThirdParty: PrivacyThirdParty{Services: []ThirdPartyService{}},
	}
}

// DefaultSchedulerTimezone is the first-run scheduler.timezone value,
// per AI.md PART 19.
const DefaultSchedulerTimezone = "America/New_York"

// DefaultBackupDiskThreshold is the percentage of the backup
// filesystem that may be in use before a scheduled backup aborts,
// per AI.md PART 22.
const DefaultBackupDiskThreshold = 90

// DefaultTorConfig returns the AI.md PART 32.1 first-run tor block.
func DefaultTorConfig() Tor {
	return Tor{
		Enabled:                   true,
		PublishAddress:            false,
		Binary:                    "",
		StartupTimeout:            60,
		UseNetwork:                false,
		AllowUserPreference:       true,
		MaxCircuits:               32,
		CircuitTimeout:            60,
		BootstrapTimeout:          180,
		SafeLogging:               true,
		MaxStreamsPerCircuit:      100,
		CloseCircuitOnStreamLimit: true,
		BandwidthRate:             "1 MB",
		BandwidthBurst:            "2 MB",
		MaxMonthlyBandwidth:       "100 GB",
		NumIntroPoints:            3,
		VirtualPort:               80,
	}
}

// DefaultI2PConfig returns the AI.md PART 32.2 first-run i2p block.
// The enabled default is computed from application-container detection.
func DefaultI2PConfig() I2P {
	return I2P{
		Enabled:          paths.IsApplicationContainer(),
		PublishAddress:   false,
		Binary:           "",
		SAMAddress:       "",
		VirtualPort:      80,
		InboundLength:    3,
		OutboundLength:   3,
		InboundQuantity:  5,
		OutboundQuantity: 5,
		SignatureType:    7,
	}
}

// DefaultUpdateBranch is the first-run release channel, per AI.md
// PART 23.
const DefaultUpdateBranch = "stable"

// DefaultMetricsDurationBuckets are the request-duration histogram
// buckets, in seconds, per AI.md PART 21.
var DefaultMetricsDurationBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// DefaultMetricsSizeBuckets are the request/response-size histogram
// buckets, in bytes, per AI.md PART 21.
var DefaultMetricsSizeBuckets = []float64{100, 1000, 10000, 100000, 1000000, 10000000}

// defaultSchedulerTasks returns the built-in task table from AI.md
// PART 19 "Task Configuration", so every task has a documented
// schedule even before an operator touches server.yml.
func defaultSchedulerTasks() map[string]SchedulerTask {
	tasks := map[string]SchedulerTask{
		"ssl_renewal":                {Schedule: "0 3 * * *", Enabled: true},
		"geoip_update":               {Schedule: "0 3 * * 0", Enabled: true},
		"blocklist_update":           {Schedule: "0 4 * * *", Enabled: true, RetryOnFail: true, RetryDelay: Duration(time.Hour)},
		"cve_update":                 {Schedule: "0 5 * * *", Enabled: true, RetryOnFail: true, RetryDelay: Duration(time.Hour)},
		"update_check":               {Schedule: "0 6 * * *", Enabled: true},
		"session_cleanup":            {Schedule: "@every 15m", Enabled: true},
		"webhook_delivery":           {Schedule: "@every 1m", Enabled: true, Description: "Deliver queued outbound notifications"},
		"token_cleanup":              {Schedule: "@every 15m", Enabled: true},
		"dhcp_lease_expiry":          {Schedule: "@every 1m", Enabled: true, Description: "Expire DHCP leases and remove owned DNS records"},
		"privacy_request_worker":     {Schedule: "@every 1m", Enabled: true},
		"privacy_request_cleanup":    {Schedule: "45 3 * * *", Enabled: true},
		"public_ip_refresh":          {Schedule: "@every 12h", Enabled: true},
		"dns_secondary_sync":         {Schedule: "@every 1m", Enabled: true, Description: "Refresh secondary DNS zones from their configured masters"},
		"dns_root_hints_refresh":     {Schedule: "@every 5m", Enabled: true, Description: "Refresh root transfers when due by SOA timers and retry unavailable hyperlocal root data"},
		"dnssec_integrity":           {Schedule: "@every 1h", Enabled: true, Description: "Advance safe DNSSEC ZSK rollovers and check DNSSEC integrity and RDAP registration expiry"},
		"tftp_agent_policy_refresh":  {Schedule: "@every 30s", Enabled: true, Description: "Refresh TFTP source access from active agent addresses"},
		"custom_domain_verification": {Schedule: "*/15 * * * *", Enabled: true, Description: "Retry pending domain verifications"},
		"custom_domain_ssl_renewal":  {Schedule: "0 4 * * *", Enabled: true},
		"custom_domain_cleanup":      {Schedule: "0 5 * * *", Enabled: true, Description: "Remove unverified domains after TTL"},
		"security_cleanup":           {Schedule: "30 3 * * *", Enabled: true},
		"ip_block_cleanup":           {Schedule: "@every 1m", Enabled: true},
		"keyserver_retry":            {Schedule: "@every 15m", Enabled: true},
		"log_rotation":               {Schedule: "0 0 * * *", Enabled: true},
		"backup_daily": {
			Schedule: "0 2 * * *",
			Enabled:  true,
		},
		"backup_hourly":     {Schedule: "@hourly", Enabled: false},
		"database_check":    {Schedule: "@every 1m", Enabled: true},
		"disk_check":        {Schedule: "@every 5m", Enabled: true},
		"healthcheck_self":  {Schedule: "@every 5m", Enabled: true},
		"health_probe":      {Schedule: "@every 30s", Enabled: true},
		"tor_health":        {Schedule: "@every 10m", Enabled: true},
		"i2p_health":        {Schedule: "@every 10m", Enabled: true},
		"cluster_heartbeat": {Schedule: "@every 30s", Enabled: true},
		"cluster_prune":     {Schedule: "@every 1m", Enabled: true},
	}
	for name, task := range tasks {
		task.Timeout = Duration(time.Hour)
		tasks[name] = task
	}
	return tasks
}

// DefaultNotificationPosition is the first-run toast anchor, per AI.md
// PART 18 "Sane Defaults".
const DefaultNotificationPosition = "top-right"

// DefaultSMTPPort is the first-run SMTP submission port, per AI.md
// PART 18 "SMTP Config".
const DefaultSMTPPort = 587

// defaultNotificationEvents returns the per-event email-send defaults
// from AI.md PART 18 "Configuration". Every entry here can be
// overridden by an admin or a recipient, except the Security-category
// events (login_alert, security_alert, password_changed,
// token_regenerated), which PART 18's "Notification Preferences"
// table marks as never user-disableable — that rule is enforced in
// the notify decision engine, not by omitting them here.
func defaultNotificationEvents() map[string]bool {
	return map[string]bool{
		"startup":            false,
		"shutdown":           false,
		"backup_complete":    false,
		"backup_failed":      true,
		"ssl_expiring":       true,
		"ssl_renewed":        false,
		"ssl_renewal_failed": true,
		"login_alert":        true,
		"security_alert":     true,
		"scheduler_error":    true,
		"password_changed":   true,
		"token_regenerated":  true,
		"update_available":   false,
		"update_installed":   true,
	}
}
