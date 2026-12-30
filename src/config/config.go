// Package config loads, validates, and persists redxt's server.yml
// configuration.
//
// It implements AI.md PART 5 (Configuration) for the file location,
// legacy-name migration, and the random 64000-64999 first-run port
// range, and AI.md PART 12 (Server Configuration) for the full
// configuration tree: base URL, request limits, compression, trusted
// proxies, Tor, sessions, rate limiting, i18n, cache, and the PART 11
// logging tree.
//
// The governing rule from PART 12 is that an invalid value is never
// fatal: it is replaced with the documented default and a warning is
// recorded. Load therefore never fails because of a bad value, only
// because of unreadable or unparseable files.
package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/redxt/src/paths"
)

// Config is the full in-memory server.yml document.
type Config struct {
	Server     Server          `yaml:"server"`
	DNS        DNS             `yaml:"dns"`
	DHCPv4     DHCP            `yaml:"dhcpv4"`
	DHCPv6     DHCP            `yaml:"dhcpv6"`
	TFTP       TFTP            `yaml:"tftp"`
	ConfigPath ConfigDirectory `yaml:"config,omitempty"`
	Data       Data            `yaml:"data,omitempty"`
	CachePath  ConfigDirectory `yaml:"cache,omitempty"`
	Logs       Logs            `yaml:"log,omitempty"`
	Metrics    RemoteMetrics   `yaml:"metrics,omitempty"`
	BackupPath ConfigDirectory `yaml:"backup,omitempty"`
	Web        Web             `yaml:"web,omitempty"`
	Limit      LimitSettings   `yaml:"limit,omitempty"`
	CLI        CLI             `yaml:"cli,omitempty"`

	// path is the resolved location server.yml was loaded from and
	// will be saved to.
	path                           string
	secretsPath                    string
	secretsWriteBlocked            bool
	secretsUnavailable             bool
	secretsErrorLine               int
	configConflict                 bool
	dnsSecretsMigrationDeferred    bool
	backupSecretsMigrationDeferred bool
	samlSecretsMigrationDeferred   bool
	dropInPaths                    []string
	sources                        map[string]string
	snapshot                       *Config
	firstRun                       bool
	readOnlyLoad                   bool
	portFallback                   int
	clusterAPIKey                  string
	clusterAPIServer               string
	startupErrors                  []string
	databaseEnvMissingDriver       bool
	smtpRuntimeMu                  *sync.RWMutex
	smtpRuntimeHost                string
	smtpRuntimePort                int
	smtpRuntimeAvailable           bool

	// warnings collects every value that failed validation and was
	// replaced with its default. Startup logs these; they never abort
	// the process.
	warnings            []string
	clusterConfigWriter ClusterConfigWriter
	clusterSecretWriter ClusterSecretWriter
	clusterRevisions    map[string]int64
	clusterWriteMu      *sync.Mutex
	pendingRestartMu    *sync.RWMutex
	pendingRestart      []string
	restartDeferral     bool
}

var smtpRuntimeInitMu sync.Mutex

// ConfigDirectory describes the resolved configuration directory for display.
// It is informational and never participates in locating server.yml.
type ConfigDirectory struct {
	Dir string `yaml:"dir,omitempty"`
}

// CLI contains the server-side binary distribution settings from PART 33.
type CLI struct {
	BinaryDownload CLIBinaryDownload `yaml:"binary_download"`
}

// CLIBinaryDownload controls where release binaries are provisioned and
// whether CLI downloads require a valid Bearer token.
type CLIBinaryDownload struct {
	Dir         string `yaml:"dir,omitempty"`
	RequireAuth bool   `yaml:"require_auth"`
}

// DNS holds the core DNS listener settings. An empty address follows the
// server listener address; a dedicated address can isolate the data plane.
type DNS struct {
	// Enabled keeps the core DNS service available by default.
	Enabled bool `yaml:"enabled"`
	// Address overrides server.listen when a separate DNS interface is needed.
	Address string `yaml:"address,omitempty"`
	// Port is the standard DNS port unless an operator explicitly overrides it.
	Port int `yaml:"port"`
	// QueryLogRetentionDays bounds local DNS query-audit retention.
	QueryLogRetentionDays int `yaml:"query_log_retention_days"`
	// DoT configures the independent DNS-over-TLS listener.
	DoT DoT `yaml:"dot"`
	// DoQ configures the independent DNS-over-QUIC listener.
	DoQ DoQ `yaml:"doq"`
	// Recursion controls which client networks may use recursive DNS.
	Recursion DNSRecursion `yaml:"recursion"`
	// Forwarders selects the upstream pair used before iterative fallback.
	Forwarders DNSForwarderPair `yaml:"forwarders"`
	// Migration controls whether live migration may connect to private BIND sources.
	Migration DNSMigration `yaml:"migration"`
}

// DNSForwarderPair selects distinct primary and secondary upstreams.
type DNSForwarderPair struct {
	Primary   DNSForwarder `yaml:"primary"`
	Secondary DNSForwarder `yaml:"secondary"`
}

// DNSForwarder identifies a catalog profile or a custom endpoint.
type DNSForwarder struct {
	Profile   string `yaml:"profile"`
	Transport string `yaml:"transport"`
	Endpoint  string `yaml:"endpoint,omitempty"`
}

// DNSRecursion contains the client ACL and explicit public-resolver opt-in.
type DNSRecursion struct {
	AllowedCIDRs         []string                 `yaml:"allowed_cidrs"`
	AllowAny             bool                     `yaml:"allow_any"`
	NegativeTrustAnchors []DNSNegativeTrustAnchor `yaml:"negative_trust_anchors,omitempty"`
}

// DNSNegativeTrustAnchor is an explicit, temporary DNSSEC exception.
type DNSNegativeTrustAnchor struct {
	Zone      string `yaml:"zone"`
	Reason    string `yaml:"reason"`
	CreatedAt string `yaml:"created_at"`
	ExpiresAt string `yaml:"expires_at"`
}

// DNSMigration contains operator-controlled network policy for DNS imports.
type DNSMigration struct {
	// AllowPrivateTargets opts in to AXFR from RFC 1918 and IPv6 unique-local addresses.
	AllowPrivateTargets bool `yaml:"allow_private_targets"`
}

// DoT holds the DNS-over-TLS listener settings for RFC 7858.
type DoT struct {
	Enabled bool   `yaml:"enabled"`
	Address string `yaml:"address,omitempty"`
	Port    int    `yaml:"port"`
}

// DoQ holds the DNS-over-QUIC listener settings for RFC 9250.
type DoQ struct {
	Enabled bool   `yaml:"enabled"`
	Address string `yaml:"address,omitempty"`
	Port    int    `yaml:"port"`
}

// TFTP holds the read-only network-boot listener settings.
type TFTP struct {
	Enabled     bool     `yaml:"enabled"`
	Address     string   `yaml:"address,omitempty"`
	Port        int      `yaml:"port"`
	AccessCIDRs []string `yaml:"access_cidrs,omitempty"`
}

// DHCP holds one raw DHCP family listener's startup settings.
type DHCP struct {
	Enabled          bool   `yaml:"enabled"`
	Address          string `yaml:"address,omitempty"`
	AdvertiseAddress string `yaml:"advertise_address,omitempty"`
	Port             int    `yaml:"port"`
	ServerDUID       string `yaml:"server_duid,omitempty"`
}

// ClusterConfig holds server.cluster.* cluster membership settings.
type ClusterConfig struct {
	// Enabled indicates whether this node has joined a shared cluster.
	Enabled bool `yaml:"enabled,omitempty"`
	// NodeID is this node's stable, node-local cluster identity.
	NodeID string `yaml:"node_id,omitempty"`
	// DisplayName is the operator-facing node name.
	DisplayName string `yaml:"display_name,omitempty"`
	// PublicURL is the externally reachable HTTPS origin advertised by this node.
	PublicURL string `yaml:"public_url,omitempty"`
	// PruneAfter removes nodes after this much heartbeat silence; zero disables pruning.
	PruneAfter ClusterPruneDuration `yaml:"prune_after"`
}

// Server holds the server.* section of server.yml.
type Server struct {
	// Output controls color and emoji output emitted by the server binary.
	Output Output `yaml:"output"`
	// Token is the built-in operator credential. It is stored only in
	// secrets.yml and is never written to server.yml.
	Token string `yaml:"token,omitempty"`
	// Mode is the persisted application mode set by `--maintenance mode`
	// per PART 24: production, development, or debug. It sits below the
	// --mode flag and the MODE environment variable in PART 6's chain.
	Mode string `yaml:"mode"`
	// Daemonize requests background execution for manual Unix starts.
	Daemonize bool `yaml:"daemonize"`
	// PIDFile controls PID file creation on Unix outside application containers.
	PIDFile bool `yaml:"pidfile"`
	// Listen is the bind address for the HTTP admin/API surface.
	Listen string `yaml:"listen"`
	// Port is the HTTP admin/API port, persisted after the first-run
	// random selection described in PART 5.
	Port int `yaml:"port"`
	// FQDN is the operator's primary domain reference. Request URL
	// resolution remains governed by DOMAIN and the request host.
	FQDN string `yaml:"fqdn,omitempty"`
	// PublicOrigin is the fixed origin used to build links without a request.
	PublicOrigin string `yaml:"public_origin"`
	// URLDetection controls trusted-proxy FQDN learning.
	URLDetection URLDetection `yaml:"url_detection"`
	// BaseURL is the URL path prefix for all routes. Reverse-proxy
	// headers take priority over this value at request time.
	BaseURL string `yaml:"baseurl"`
	// ApplicationName is the display title.
	ApplicationName string `yaml:"application_name"`
	// ApplicationTagline is the display description.
	ApplicationTagline string `yaml:"application_tagline"`
	// AdminPath is the URL segment the admin panel is isolated under,
	// mounted as /server/{admin_path}. PART 17 requires this to be
	// configurable rather than fixed.
	AdminPath string `yaml:"admin_path"`
	// Auth holds external authentication provider settings. Provider maps
	// preserve the complete OIDC, LDAP, and SAML schema while secrets are
	// stored separately in secrets.yml.
	Auth ExternalAuth `yaml:"auth,omitempty"`
	// APIVersion is the version segment of every versioned API route,
	// used to build /api/{api_version}/... per PART 14.
	APIVersion string   `yaml:"api_version"`
	SEO        SEO      `yaml:"seo"`
	Branding   Branding `yaml:"branding"`

	SSL  SSL  `yaml:"ssl"`
	CSRF CSRF `yaml:"csrf"`

	Limits         Limits         `yaml:"limits"`
	Compression    Compression    `yaml:"compression"`
	TrustedProxies TrustedProxies `yaml:"trusted_proxies"`
	Session        Session        `yaml:"session"`
	RateLimit      RateLimit      `yaml:"-"`
	I18n           I18n           `yaml:"i18n"`
	Cache          Cache          `yaml:"cache"`
	Cluster        ClusterConfig  `yaml:"cluster"`
	Database       Database       `yaml:"database"`
	Security       Security       `yaml:"security"`
	Compliance     Compliance     `yaml:"compliance"`
	Healthz        Healthz        `yaml:"healthz"`
	Contact        Contact        `yaml:"contact"`
	Users          Users          `yaml:"users"`
	Orgs           Orgs           `yaml:"orgs"`
	Features       Features       `yaml:"features"`
	Notifications  Notifications  `yaml:"notifications"`
	Scheduler      Scheduler      `yaml:"scheduler"`
	GeoIP          GeoIP          `yaml:"geoip"`
	I2P            I2P            `yaml:"i2p"`
	Metrics        Metrics        `yaml:"-"`
	Backup         Backup         `yaml:"backup"`
	Restore        Restore        `yaml:"restore"`
	Update         Update         `yaml:"update"`
	Maintenance    Maintenance    `yaml:"maintenance"`
	Tor            Tor            `yaml:"tor"`
	Tracking       Tracking       `yaml:"tracking"`
	Privacy        Privacy        `yaml:"privacy"`
	Pages          Pages          `yaml:"pages"`
	Agents         Agents         `yaml:"agents,omitempty"`
	PXE            PXEConfig      `yaml:"pxe"`
}

// PXEConfig defines operator-controlled boot asset limits.
type PXEConfig struct {
	MaxUploadBytes ByteSize `yaml:"max_upload_bytes"`
}

// Agents contains server-side settings for managed agents.
type Agents struct {
	SigningKey string `yaml:"signing_key,omitempty"`
}

// Output contains explicit terminal output preferences. Empty or nil values
// retain automatic detection.
type Output struct {
	Color string `yaml:"color,omitempty"`
	Emoji *bool  `yaml:"emoji,omitempty"`
}

// Branding contains the operator-facing brand identity and public page fragments.
type Branding struct {
	Title       string                     `yaml:"title"`
	Tagline     LocalizedText              `yaml:"tagline"`
	Description LocalizedText              `yaml:"description"`
	Favicon     string                     `yaml:"favicon"`
	Logo        string                     `yaml:"logo"`
	Content     map[string]BrandingContent `yaml:"content"`
}

// LocalizedText accepts a single string or a language-to-string map.
type LocalizedText struct {
	Text         string
	Translations map[string]string
	IsMap        bool
	Invalid      bool
}

func (t *LocalizedText) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
		t.Text = node.Value
		return nil
	}
	if node.Kind != yaml.MappingNode {
		t.Invalid = true
		return nil
	}
	t.IsMap = true
	t.Translations = make(map[string]string, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i].Value, node.Content[i+1]
		if value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
			t.Invalid = true
			continue
		}
		t.Translations[key] = value.Value
	}
	if len(t.Translations) == 0 {
		t.Invalid = true
	}
	return nil
}

func (t LocalizedText) MarshalYAML() (any, error) {
	if t.IsMap {
		return t.Translations, nil
	}
	return t.Text, nil
}

// Resolve selects a localized value using the requested and configured fallback languages.
func (t LocalizedText) Resolve(language, defaultLanguage string) string {
	if !t.IsMap {
		return t.Text
	}
	for _, key := range []string{language, defaultLanguage, "en"} {
		if value, ok := t.Translations[key]; ok {
			return value
		}
	}
	for _, value := range t.Translations {
		return value
	}
	return ""
}

// BrandingContent is one localized operator-authored page fragment.
type BrandingContent struct {
	Format string        `yaml:"format"`
	Body   LocalizedBody `yaml:"body"`
}

// LocalizedBody accepts either one body string or a map of locale to body.
type LocalizedBody struct {
	Text         string
	Translations map[string]string
	IsMap        bool
	Present      bool
	Invalid      bool
}

func (b *LocalizedBody) UnmarshalYAML(node *yaml.Node) error {
	b.Present = true
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" {
		b.Text = node.Value
		return nil
	}
	if node.Kind != yaml.MappingNode {
		b.Invalid = true
		return nil
	}
	if node.Kind == yaml.MappingNode {
		b.IsMap = true
		b.Translations = make(map[string]string, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i].Value, node.Content[i+1]
			if value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
				b.Invalid = true
				continue
			}
			b.Translations[key] = value.Value
		}
		if len(b.Translations) == 0 {
			b.Invalid = true
		}
	}
	return nil
}

// Resolve selects a localized value, then the explicit default value.
func (b LocalizedBody) Resolve(language string) (string, bool) {
	if !b.IsMap {
		return b.Text, true
	}
	if value, ok := b.Translations[language]; ok {
		return value, true
	}
	value, ok := b.Translations["default"]
	return value, ok
}

// SEO contains metadata, verification, sitemap, and feed settings from AI.md PART 16.
type SEO struct {
	Keywords       []string          `yaml:"keywords"`
	Author         string            `yaml:"author"`
	OGImage        string            `yaml:"og_image"`
	TwitterHandle  string            `yaml:"twitter_handle"`
	TitleSeparator string            `yaml:"title_separator"`
	MetaTags       map[string]string `yaml:"meta_tags"`
	Canonical      string            `yaml:"canonical"`
	Noindex        bool              `yaml:"noindex"`
	OpenGraph      OpenGraph         `yaml:"opengraph"`
	Twitter        TwitterCard       `yaml:"twitter"`
	Verification   Verification      `yaml:"verification"`
	Sitemap        Sitemap           `yaml:"sitemap"`
	Feed           Feed              `yaml:"feed"`
}

// URLDetection controls URL variable learning from trusted proxies.
type URLDetection struct {
	Learning     bool     `yaml:"learning"`
	MinSamples   int      `yaml:"min_samples"`
	SampleWindow Duration `yaml:"sample_window"`
	LogChanges   bool     `yaml:"log_changes"`
	LiveReload   bool     `yaml:"live_reload"`
}

// OpenGraph controls generated OpenGraph metadata.
type OpenGraph struct {
	Enabled  bool   `yaml:"enabled"`
	Type     string `yaml:"type"`
	SiteName string `yaml:"site_name"`
}

// TwitterCard controls generated Twitter card metadata.
type TwitterCard struct {
	Enabled bool   `yaml:"enabled"`
	Card    string `yaml:"card"`
	Creator string `yaml:"creator"`
}

// Verification contains validated search and service ownership tokens.
type Verification struct {
	Google    string    `yaml:"google"`
	Bing      string    `yaml:"bing"`
	Yandex    string    `yaml:"yandex"`
	Baidu     string    `yaml:"baidu"`
	Pinterest string    `yaml:"pinterest"`
	Facebook  string    `yaml:"facebook"`
	Custom    []MetaTag `yaml:"custom"`
}

// MetaTag is an operator-defined verified metadata entry.
type MetaTag struct {
	Name    string `yaml:"name"`
	Content string `yaml:"content"`
}

// Sitemap controls the maximum public URLs emitted by sitemap files.
type Sitemap struct {
	MaxURLs       int  `yaml:"max_urls"`
	IncludeImages bool `yaml:"include_images"`
}

// Feed controls the number of public items and display title in syndication.
type Feed struct {
	MaxItems int    `yaml:"max_items"`
	Title    string `yaml:"title"`
}

// Compliance lists the independent deployment standards configured by PART 0.
type Compliance struct {
	GDPR bool `yaml:"gdpr"`
	CCPA bool `yaml:"ccpa"`
	// HIPAA activates the healthcare security minimums.
	HIPAA bool `yaml:"hipaa"`
	// SOC2 activates the service-organization security minimums.
	SOC2 bool `yaml:"soc2"`
	// PCIDSS activates the payment-card security minimums.
	PCIDSS   bool `yaml:"pci_dss"`
	ISO27001 bool `yaml:"iso27001"`
	FedRAMP  bool `yaml:"fedramp"`
	LGPD     bool `yaml:"lgpd"`
	PIPEDA   bool `yaml:"pipeda"`
	APPI     bool `yaml:"appi"`
	PDPA     bool `yaml:"pdpa"`
}

// Maintenance configures recovery pacing and disk-pressure cleanup.
type Maintenance struct {
	SelfHealing SelfHealing        `yaml:"self_healing"`
	Cleanup     MaintenanceCleanup `yaml:"cleanup"`
	Notify      MaintenanceNotify  `yaml:"notify"`
}

// SelfHealing controls retry pacing after a recoverable startup failure.
type SelfHealing struct {
	RetryInterval Duration `yaml:"retry_interval"`
	MaxAttempts   int      `yaml:"max_attempts"`
}

// MaintenanceCleanup configures actions used to recover from disk pressure.
type MaintenanceCleanup struct {
	DiskThreshold    int `yaml:"disk_threshold"`
	LogRetentionDays int `yaml:"log_retention_days"`
}

// MaintenanceNotify controls notices when maintenance begins or ends.
type MaintenanceNotify struct {
	OnEnter bool `yaml:"on_enter"`
	OnExit  bool `yaml:"on_exit"`
}

// Privacy contains deployment-specific privacy facts and consent settings
// shown on public pages and returned by the privacy API.
type Privacy struct {
	Data       PrivacyData       `yaml:"data"`
	Retention  PrivacyRetention  `yaml:"retention"`
	Consent    PrivacyConsent    `yaml:"consent"`
	Cookies    PrivacyCookies    `yaml:"cookies"`
	ThirdParty PrivacyThirdParty `yaml:"third_party"`
}

// Tracking selects one optional analytics integration.
type Tracking struct {
	Type string `yaml:"type"`
	ID   string `yaml:"id"`
	URL  string `yaml:"url"`
}

type PrivacyData struct {
	Sold           bool               `yaml:"sold"`
	StoredOnServer bool               `yaml:"stored_on_server"`
	Sharing        []SharingCondition `yaml:"sharing"`
}

type SharingCondition struct {
	Condition string `yaml:"condition"`
	When      string `yaml:"when"`
	Data      string `yaml:"data"`
}

type PrivacyRetention struct {
	Period            string `yaml:"period"`
	ExportAvailable   bool   `yaml:"export_available"`
	DeletionAvailable bool   `yaml:"deletion_available"`
}

type PrivacyConsent struct {
	ShowUntilAcknowledged bool   `yaml:"show_until_acknowledged"`
	Message               string `yaml:"message"`
	MessageIfSold         string `yaml:"message_if_sold"`
	PolicyText            string `yaml:"policy_text"`
	PolicyURL             string `yaml:"policy_url"`
	PolicyVersion         string `yaml:"policy_version"`
	ButtonsDecline        string `yaml:"buttons_decline"`
	ButtonsAccept         string `yaml:"buttons_accept"`
	ShowPreferences       bool   `yaml:"show_preferences"`
	PreferencesText       string `yaml:"preferences_text"`
}

type PrivacyCookies struct {
	PreferencesEnabled bool `yaml:"preferences_enabled"`
	AnalyticsEnabled   bool `yaml:"analytics_enabled"`
}

type PrivacyThirdParty struct {
	Services []ThirdPartyService `yaml:"services"`
}

type ThirdPartyService struct {
	Name      string `yaml:"name"`
	Purpose   string `yaml:"purpose"`
	DataSent  string `yaml:"data_sent"`
	PolicyURL string `yaml:"policy_url"`
}

// Data holds data.* settings whose credentials are managed by the server.
type Data struct {
	Dir   string    `yaml:"dir,omitempty"`
	CVE   CVEData   `yaml:"cve"`
	Trivy TrivyData `yaml:"trivy"`
}

// CVEData configures the NVD API integration.
type CVEData struct {
	Source string `yaml:"source,omitempty"`
	APIKey string `yaml:"api_key,omitempty"`
}

// TrivyData configures the optional OCI vulnerability database.
type TrivyData struct {
	Enabled bool   `yaml:"enabled"`
	Source  string `yaml:"source,omitempty"`
}

// Pages groups page-specific settings.
type Pages struct {
	Contact ContactPage `yaml:"contact"`
	Help    HelpPages   `yaml:"help"`
}

// HelpPages holds the project-specific expansion of built-in public help pages.
type HelpPages struct {
	MCP string `yaml:"mcp"`
}

// ContactPage configures the public report/contact form.
type ContactPage struct {
	Enabled          bool            `yaml:"enabled"`
	Captcha          string          `yaml:"captcha"`
	CaptchaSiteKey   string          `yaml:"captcha_site_key,omitempty"`
	CaptchaSecretKey string          `yaml:"captcha_secret_key,omitempty"`
	Antispam         ContactAntispam `yaml:"antispam"`
	SuccessMessage   string          `yaml:"success_message"`
}

// ContactAntispam contains all rate and fill-time guards for the public
// anonymous contact/report form.
type ContactAntispam struct {
	Honeypot             bool     `yaml:"honeypot"`
	MinFillSeconds       int      `yaml:"min_fill_seconds"`
	MaxAgeSeconds        int      `yaml:"max_age_seconds"`
	PerIP                int      `yaml:"per_ip"`
	PerEmail             int      `yaml:"per_email"`
	Global               int      `yaml:"global"`
	Window               Duration `yaml:"window"`
	MaxLinks             int      `yaml:"max_links"`
	RejectMarkup         bool     `yaml:"reject_markup"`
	BlockedWords         []string `yaml:"blocked_words"`
	BlockedEmailDomains  []string `yaml:"blocked_email_domains"`
	Strikes              int      `yaml:"strikes"`
	BanHours             int      `yaml:"ban_hours"`
	ReviewMinSeconds     int      `yaml:"review_min_seconds"`
	ReviewMaxSeconds     int      `yaml:"review_max_seconds"`
	DuplicateWindowHours int      `yaml:"duplicate_window_hours"`
}

// ExternalAuth contains the named external identity provider families.
type ExternalAuth struct {
	PartialSessionTTL Duration           `yaml:"partial_session_ttl"`
	OIDC              AuthProviderFamily `yaml:"oidc"`
	LDAP              AuthProviderFamily `yaml:"ldap"`
	SAML              AuthProviderFamily `yaml:"saml"`
}

// AuthProviderFamily stores provider configuration by name.
type AuthProviderFamily struct {
	Enabled   bool             `yaml:"enabled,omitempty"`
	Providers []map[string]any `yaml:"providers,omitempty"`
}

// Users holds server.users.* per AI.md PART 34 "Multi-User".
type Users struct {
	// Enabled turns the Regular User subsystem on. Regular Users are
	// end users; they are never Server Admins and live in their own
	// tables.
	Enabled bool `yaml:"enabled"`
	// UsernameBlocklistExtra adds exact entries to the built-in regular-user
	// username blocklist. It never changes the shared reserved-name list.
	UsernameBlocklistExtra []string `yaml:"username_blocklist_extra"`

	Registration Registration `yaml:"registration"`
	Auth         UserAuth     `yaml:"auth"`
	Tokens       UserTokens   `yaml:"tokens"`
	Profile      UserProfile  `yaml:"profile"`
}

// Registration holds server.users.registration.* per PART 34.
type Registration struct {
	// Mode is open, invite, admin_only, or disabled. redxt defaults to
	// invite per IDEA.md, which overrides the spec-wide default of open.
	Mode string `yaml:"mode"`
	// RequireEmailVerification withholds a usable account until the
	// address is confirmed.
	RequireEmailVerification bool `yaml:"require_email_verification"`
	// AllowedDomains restricts signup to these email domains. An empty
	// list allows every domain that is not blocked.
	AllowedDomains []string `yaml:"allowed_domains"`
	// BlockedDomains refuses signup from these email domains.
	BlockedDomains []string `yaml:"blocked_domains"`
	// InviteExpirationDays is how long an issued invite stays redeemable.
	InviteExpirationDays int `yaml:"invite_expiration_days"`
}

// UserAuth holds server.users.auth.* per PART 34.
type UserAuth struct {
	// SessionDuration is the absolute lifetime of a user session.
	SessionDuration Duration `yaml:"session_duration"`
	// Allow2FA lets a user enroll a second factor.
	Allow2FA bool `yaml:"allow_2fa"`
	// Require2FA refuses a session until a second factor is enrolled.
	Require2FA bool `yaml:"require_2fa"`
	// PasswordMinLength is the shortest accepted password.
	PasswordMinLength int `yaml:"password_min_length"`
	// PasswordRequireUppercase demands an uppercase letter.
	PasswordRequireUppercase bool `yaml:"password_require_uppercase"`
	// PasswordRequireLowercase demands a lowercase letter.
	PasswordRequireLowercase bool `yaml:"password_require_lowercase"`
	// PasswordRequireNumber demands a digit.
	PasswordRequireNumber bool `yaml:"password_require_number"`
	// PasswordRequireSpecial demands a non-alphanumeric character.
	PasswordRequireSpecial bool `yaml:"password_require_special"`
}

// UserTokens holds server.users.tokens.* per PART 34.
type UserTokens struct {
	// Enabled lets a user mint personal API tokens.
	Enabled bool `yaml:"enabled"`
	// MaxPerUser caps how many live tokens one user may hold.
	MaxPerUser int `yaml:"max_per_user"`
	// ExpirationDays is the default token lifetime. Zero means the
	// token does not expire on its own.
	ExpirationDays int `yaml:"expiration_days"`
}

// UserProfile holds server.users.profile.* per PART 34.
type UserProfile struct {
	// DefaultVisibility is public or private for a new account.
	DefaultVisibility string `yaml:"default_visibility"`
	// AllowBio lets a user publish a biography.
	AllowBio bool `yaml:"allow_bio"`
	// AllowWebsite lets a user publish a website link.
	AllowWebsite bool `yaml:"allow_website"`
	// AllowLocation lets a user publish a location.
	AllowLocation bool `yaml:"allow_location"`
	// AllowAvatar lets a user publish an avatar URL.
	AllowAvatar bool `yaml:"allow_avatar"`
}

// Orgs holds server.orgs.* per AI.md PART 35 "Organizations".
type Orgs struct {
	// Enabled turns organizations on. PART 35 requires PART 34, so this
	// has no effect while users are disabled.
	Enabled bool `yaml:"enabled"`

	Creation OrgCreation `yaml:"creation"`
	Profile  OrgProfile  `yaml:"profile"`
	Members  OrgMembers  `yaml:"members"`
}

// OrgCreation holds server.orgs.creation.* per PART 35.
type OrgCreation struct {
	// Mode is open, invite, admin_only, or disabled.
	Mode string `yaml:"mode"`
	// MaxPerUser caps how many organizations one user may own. Zero
	// means unlimited. The personal organization does not count.
	MaxPerUser int `yaml:"max_per_user"`
}

// OrgProfile holds server.orgs.profile.* per PART 35.
type OrgProfile struct {
	// DefaultVisibility is public or private for a new organization.
	DefaultVisibility string `yaml:"default_visibility"`
}

// OrgMembers holds server.orgs.members.* per PART 35.
type OrgMembers struct {
	// DefaultRole is the role a new member receives.
	DefaultRole string `yaml:"default_role"`
	// AllowInvites lets a member below admin invite others.
	AllowInvites bool `yaml:"allow_invites"`
	// Require2FA refuses membership to an account without a second
	// factor enrolled.
	Require2FA bool `yaml:"require_2fa"`
}

// Features holds server.features.* — the optional subsystems that are
// switched on per deployment rather than per request.
type Features struct {
	CustomDomains CustomDomains `yaml:"custom_domains"`
	DDNS          DDNSProvider  `yaml:"ddns"`
}

// DDNSProvider holds operator-selected dynamic DNS provider settings.
type DDNSProvider struct {
	// ParentZones are authoritative zones where users may register hostnames.
	ParentZones []string `yaml:"parent_zones"`
	// MaxHostsPerUser limits a user's live DDNS hosts. Zero means unlimited.
	MaxHostsPerUser int `yaml:"max_hosts_per_user"`
}

// CustomDomains holds server.features.custom_domains.* per AI.md PART 36.
type CustomDomains struct {
	// MaxDomainsPerUser caps how many domains one user may hold in their
	// personal organization. Zero means unlimited.
	MaxDomainsPerUser int `yaml:"max_domains_per_user"`
	// MaxDomainsPerOrg caps how many domains one shared organization may
	// hold. Zero means unlimited.
	MaxDomainsPerOrg int `yaml:"max_domains_per_org"`
	// RequireSSL refuses to activate a domain without a certificate.
	RequireSSL bool `yaml:"require_ssl"`
	// AllowApex permits a registrable apex such as example.com.
	AllowApex bool `yaml:"allow_apex"`
	// AllowSubdomain permits a subdomain such as api.example.com.
	AllowSubdomain bool `yaml:"allow_subdomain"`
	// AllowWildcard permits a wildcard such as *.example.com. A
	// wildcard needs a DNS-01 challenge, so it is off by default.
	AllowWildcard bool `yaml:"allow_wildcard"`
	// VerificationTTL is how long an issued verification token stays
	// valid before it must be reissued.
	VerificationTTL Duration `yaml:"verification_ttl"`
	// Reserved lists domains that can never be claimed.
	Reserved []string `yaml:"reserved"`
	// BlockedPatterns lists regular expressions a domain must not match.
	BlockedPatterns []string `yaml:"blocked_patterns"`
}

// Notifications holds server.notifications.* per AI.md PART 18 "Email &
// Notifications" — the WebUI toast/banner/notification-center settings
// and the SMTP-backed email settings, including the per-event send
// toggles.
type Notifications struct {
	WebUI         NotificationsWebUI        `yaml:"webui"`
	RetentionDays int                       `yaml:"retention_days"`
	Email         NotificationsEmail        `yaml:"email"`
	DatabaseError DatabaseErrorNotification `yaml:"database_error"`
	DiskLow       DiskLowNotification       `yaml:"disk_low"`
}

// DatabaseErrorNotification controls database probe alerts.
type DatabaseErrorNotification struct {
	Enabled  bool     `yaml:"enabled"`
	Failures int      `yaml:"failures"`
	Repeat   Duration `yaml:"repeat"`
}

// DiskLowNotification controls filesystem capacity alerts.
type DiskLowNotification struct {
	Enabled          bool     `yaml:"enabled"`
	ThresholdPercent int      `yaml:"threshold_percent"`
	Repeat           Duration `yaml:"repeat"`
}

// NotificationsWebUI holds server.notifications.webui.*.
type NotificationsWebUI struct {
	// Position is where a toast is anchored on screen.
	Position string `yaml:"position"`
	// Duration is how long a non-error toast stays visible before it
	// auto-dismisses. An error toast is never auto-dismissed.
	Duration Duration `yaml:"duration"`
	// WarningDuration is how long warning toasts remain visible.
	WarningDuration Duration `yaml:"warning_duration"`
}

// NotificationsEmail holds server.notifications.email.*.
type NotificationsEmail struct {
	SMTP SMTPConfig `yaml:"smtp"`
	From EmailFrom  `yaml:"from"`
	// Events maps each notification event name to whether it sends an
	// email in addition to its WebUI notification. Security-category
	// events are never user-disableable regardless of this map.
	Events map[string]bool `yaml:"events"`
}

// SMTPConfig holds server.notifications.email.smtp.*. An empty Host
// means autodetect at startup; a non-empty Host is tested at startup
// instead.
type SMTPConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password,omitempty"`
	// TLS is one of config.SMTPTLSModes: auto, starttls, tls, none.
	TLS string `yaml:"tls"`
}

// SetSMTPRuntime records the endpoint that passed the startup handshake.
// Discovered endpoints remain process-local and are never persisted.
func (c *Config) SetSMTPRuntime(host string, port int, available bool) {
	if c == nil {
		return
	}
	smtpRuntimeInitMu.Lock()
	if c.smtpRuntimeMu == nil {
		c.smtpRuntimeMu = &sync.RWMutex{}
	}
	mu := c.smtpRuntimeMu
	smtpRuntimeInitMu.Unlock()
	mu.Lock()
	c.smtpRuntimeHost, c.smtpRuntimePort, c.smtpRuntimeAvailable = host, port, available
	mu.Unlock()
}

// SMTPRuntime returns the active endpoint and whether startup verified it.
func (c *Config) SMTPRuntime() (string, int, bool) {
	if c == nil {
		return "", 0, false
	}
	smtpRuntimeInitMu.Lock()
	mu := c.smtpRuntimeMu
	smtpRuntimeInitMu.Unlock()
	if mu == nil {
		return "", 0, false
	}
	mu.RLock()
	defer mu.RUnlock()
	return c.smtpRuntimeHost, c.smtpRuntimePort, c.smtpRuntimeAvailable
}

// SMTPTransport overlays the verified runtime endpoint on the configured
// credentials and reports whether email delivery is available.
func (c *Config) SMTPTransport() (SMTPConfig, bool) {
	if c == nil {
		return SMTPConfig{}, false
	}
	settings := c.Server.Notifications.Email.SMTP
	host, port, available := c.SMTPRuntime()
	if host != "" {
		settings.Host, settings.Port = host, port
	}
	return settings, available
}

// SMTPAvailable reports whether the startup handshake verified delivery.
func (c *Config) SMTPAvailable() bool {
	_, available := c.SMTPTransport()
	return available
}

// EmailFrom holds server.notifications.email.from.*. An empty Name
// falls back to the application name; an empty Email falls back to
// no-reply@{fqdn}.
type EmailFrom struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

// SSL holds server.ssl.* per AI.md PART 15 "SSL/TLS & Let's Encrypt".
// Empty Cert and Key mean the certificate is auto-detected through the
// PART 15 lookup order rather than loaded from a fixed path.
type SSL struct {
	// Enabled forces HTTPS on the configured port. Port 443 implies
	// HTTPS on its own; this setting overrides for any other port.
	Enabled bool `yaml:"enabled"`
	// Port is the HTTPS listener port when the server runs a dual
	// HTTP/HTTPS pair, as written `port: "80,443"` on the command line
	// or in a legacy config. Zero means no separate HTTPS listener.
	Port int `yaml:"port"`
	// Cert is an optional manual certificate path override.
	Cert string `yaml:"cert"`
	// Key is an optional manual private key path override.
	Key string `yaml:"key"`
	// MinVersion is the lowest negotiated TLS version, TLS1.2 or TLS1.3.
	MinVersion string `yaml:"min_version"`

	LetsEncrypt LetsEncrypt `yaml:"letsencrypt"`
}

// LetsEncrypt holds server.ssl.letsencrypt.* per PART 15.
type LetsEncrypt struct {
	// Enabled turns on automatic ACME certificate issuance and renewal.
	Enabled bool `yaml:"enabled"`
	// Email is the ACME account contact address.
	Email string `yaml:"email"`
	// Challenge is http-01, tls-alpn-01, or dns-01.
	Challenge string `yaml:"challenge"`
	// Staging directs issuance at the Let's Encrypt staging endpoint.
	Staging bool `yaml:"staging"`
	// DNSProvider is the lego DNS provider name used by dns-01.
	DNSProvider string `yaml:"dns_provider,omitempty"`
	// DNSCredentials maps lego environment-variable names to encrypted
	// provider credentials. Values are plaintext only in memory.
	DNSCredentials map[string]string `yaml:"dns_credentials,omitempty"`
}

// Web holds the root web.* policy knobs defined in AI.md PART 15 and 16.
type Web struct {
	// CORS is the Access-Control-Allow-Origin policy. "*" allows all
	// origins; "" disables CORS; other values name origins or keywords.
	CORS          string            `yaml:"cors"`
	Headers       WebHeaders        `yaml:"headers"`
	Robots        Robots            `yaml:"robots"`
	LLMS          LLMS              `yaml:"llms"`
	Announcements SiteAnnouncements `yaml:"announcements" json:"announcements"`

	HSTS     HSTS        `yaml:"hsts"`
	Reports  WebReports  `yaml:"reports"`
	CSP      CSP         `yaml:"csp"`
	Security WebSecurity `yaml:"security"`
	UI       WebUI       `yaml:"ui"`
}

// CSP controls whether the generated Content-Security-Policy is enforced.
type CSP struct {
	Enabled           bool    `yaml:"enabled"`
	ReportsEnabled    bool    `yaml:"reports_enabled"`
	ReportsSampleRate float64 `yaml:"reports_sample_rate"`
}

// LLMS configures optional generated llms.txt details.
type LLMS struct {
	IncludeEndpoints bool          `yaml:"include_endpoints"`
	IncludeSchemas   bool          `yaml:"include_schemas"`
	CustomSections   []LLMSSection `yaml:"custom_sections"`
}

// LLMSSection is one operator-authored section appended to llms.txt.
type LLMSSection struct {
	Title   string `yaml:"title"`
	Content string `yaml:"content"`
}

// SiteAnnouncements holds operator-authored public maintenance notices.
type SiteAnnouncements struct {
	Enabled  bool           `yaml:"enabled" json:"enabled"`
	Messages []Announcement `yaml:"messages" json:"messages"`
}

// Announcement is one scheduled public notice.
type Announcement struct {
	ID          string `yaml:"id" json:"id"`
	Type        string `yaml:"type" json:"type"`
	Title       string `yaml:"title" json:"title"`
	Message     string `yaml:"message" json:"message"`
	Start       string `yaml:"start" json:"start"`
	End         string `yaml:"end" json:"end"`
	Dismissible bool   `yaml:"dismissible" json:"dismissible"`
}

// WebUI holds global visual presentation defaults.
type WebUI struct {
	Theme  string `yaml:"theme"`
	Accent string `yaml:"accent"`
}

// WebHeaders controls browser reporting and response-header behavior.
type WebHeaders struct {
	ClearSiteDataOnLogout            bool    `yaml:"clear_site_data_on_logout"`
	ClearSiteDataOnAccountDelete     bool    `yaml:"clear_site_data_on_account_delete"`
	ClearSiteDataOnConsentWithdrawal bool    `yaml:"clear_site_data_on_consent_withdrawal"`
	ClearSiteDataExecutionContexts   bool    `yaml:"clear_site_data_execution_contexts"`
	HonorDNT                         bool    `yaml:"honor_dnt"`
	ServerTimingInDebugOnly          bool    `yaml:"server_timing_in_debug_only"`
	NELEnabled                       bool    `yaml:"nel_enabled"`
	NELMaxAgeSeconds                 int     `yaml:"nel_max_age_seconds"`
	NELIncludeSubdomains             bool    `yaml:"nel_include_subdomains"`
	NELSampleRate                    float64 `yaml:"nel_sample_rate"`
}

// WebReports controls the shared anonymous browser-report rate limit.
type WebReports struct {
	RateLimitPerMinute  int `yaml:"rate_limit_per_minute"`
	RateLimitPerIPBurst int `yaml:"rate_limit_per_ip_burst"`
}

// Robots holds the public crawler allow and deny path prefixes.
type Robots struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

// WebSecurity configures the RFC 9116 security.txt contact and publication
// metadata. Expiration is recalculated for each generated document.
type WebSecurity struct {
	Policy     string   `yaml:"policy,omitempty"`
	ReportURL  string   `yaml:"report_url"`
	Keyservers []string `yaml:"keyservers"`
	Expires    string   `yaml:"expires,omitempty"`
}

// CSRF holds server.csrf.* per PART 16 "CSRF Protection".
type CSRF struct {
	// Enabled turns on same-site token validation for cookie-authed
	// state-changing requests.
	Enabled bool `yaml:"enabled"`
	// Secure controls the CSRF cookie's Secure attribute: auto, true, or false.
	Secure string `yaml:"secure"`
	// ExemptPaths lists route prefixes that skip CSRF validation.
	ExemptPaths []string `yaml:"exempt_paths"`
}

// HSTS holds web.hsts.* per PART 15. The header is emitted only
// when the request was served over TLS.
type HSTS struct {
	// Enabled turns on Strict-Transport-Security.
	Enabled bool `yaml:"enabled"`
	// MaxAge is the max-age directive in seconds.
	MaxAge int `yaml:"max_age_seconds"`
	// IncludeSubdomains adds the includeSubDomains directive.
	IncludeSubdomains bool `yaml:"include_subdomains"`
	// Preload adds the preload directive.
	Preload bool `yaml:"preload"`
}

// Limits holds server.limits.* per PART 12 "Request Limits".
type Limits struct {
	// MaxBodySize is the largest accepted request body.
	MaxBodySize ByteSize `yaml:"max_body_size"`
	// ReadTimeout bounds reading the request.
	ReadTimeout Duration `yaml:"read_timeout"`
	// WriteTimeout bounds writing the response.
	WriteTimeout Duration `yaml:"write_timeout"`
	// IdleTimeout bounds an idle keep-alive connection.
	IdleTimeout Duration `yaml:"idle_timeout"`
}

// Compression holds server.compression.* per PART 12 "Response
// Compression".
type Compression struct {
	// Enabled turns response compression on.
	Enabled bool `yaml:"enabled"`
	// Level is the gzip compression level, 1 through 9.
	Level int `yaml:"level"`
	// Types lists the MIME types eligible for compression.
	Types []string `yaml:"types"`
}

// TrustedProxies holds server.trusted_proxies.* per PART 12. Private
// and loopback ranges are always trusted and are never listed here.
type TrustedProxies struct {
	// Additional lists extra IPs, CIDRs, or DNS names to trust as
	// upstream proxies, for proxies on routable networks.
	Additional []string `yaml:"additional"`
}

// Session holds server.session.* per PART 12 "Session Configuration".
type Session struct {
	// Admin configures the admin session cookie.
	Admin SessionScope `yaml:"admin"`
	// User configures the end-user session cookie.
	User SessionScope `yaml:"user"`
	// ExtendOnActivity resets the idle timeout on every request.
	ExtendOnActivity bool `yaml:"extend_on_activity"`
	// Secure controls the cookie Secure attribute: auto, true, false.
	Secure string `yaml:"secure"`
	// HTTPOnly controls the cookie HttpOnly attribute.
	HTTPOnly bool `yaml:"http_only"`
	// SameSite controls the cookie SameSite attribute: strict, lax,
	// none. The default is strict, matching the PART 11 CSRF defense.
	SameSite string `yaml:"same_site"`
}

// SessionScope holds the per-audience session settings.
type SessionScope struct {
	// CookieName is the session cookie name.
	CookieName string `yaml:"cookie_name"`
	// MaxAge is the absolute session lifetime.
	MaxAge Duration `yaml:"max_age"`
	// IdleTimeout expires a session after inactivity.
	IdleTimeout Duration `yaml:"idle_timeout"`
}

// RateLimit holds server.rate_limit.* per PART 12 "Rate Limiting".
type RateLimit struct {
	// Read limits GET and HEAD requests.
	Read RateBucket `yaml:"read"`
	// Write limits POST, PUT, PATCH, and DELETE requests.
	Write RateBucket `yaml:"write"`
	// Health limits the health and status endpoints.
	Health RateBucket `yaml:"health"`
	// GlobalBurst is the absolute per-IP ceiling across all endpoint
	// classes, in requests per minute.
	GlobalBurst int `yaml:"global_burst"`
	// Auth holds the stricter authentication limits, applied
	// independently of the general limits above.
	Auth AuthRateLimit `yaml:"auth"`
}

// AuthRateLimit holds server.rate_limit.auth.* per PART 12.
type AuthRateLimit struct {
	// Login limits login attempts per IP and per identifier.
	Login RateBucket `yaml:"login"`
	// PasswordReset limits password-reset requests per IP.
	PasswordReset RateBucket `yaml:"password_reset"`
	// Registration limits registration attempts per IP.
	Registration RateBucket `yaml:"registration"`
}

// RateBucket is one sliding-window rate-limit rule.
type RateBucket struct {
	// Requests is the number of requests allowed in the window.
	Requests int `yaml:"requests"`
	// Window is the sliding window length.
	Window Duration `yaml:"window"`
}

// LimitSettings is the canonical root limit.* request policy. Windows are
// stored as integer seconds as required by AI.md PART 12.
type LimitSettings struct {
	Read              LimitBucket       `yaml:"read"`
	Write             LimitBucket       `yaml:"write"`
	Health            LimitBucket       `yaml:"health"`
	Strict            LimitBucket       `yaml:"strict"`
	AuthFailures      LimitAuthFailures `yaml:"auth_failures"`
	FileUpload        LimitBucket       `yaml:"file_upload"`
	GlobalBurst       int               `yaml:"global_burst"`
	MaxBodySize       ByteSize          `yaml:"max_body_size"`
	MaxActiveRequests *int              `yaml:"max_active_requests,omitempty"`
	ReadTimeout       Duration          `yaml:"read_timeout"`
	WriteTimeout      Duration          `yaml:"write_timeout"`
	IdleTimeout       Duration          `yaml:"idle_timeout"`
}

// LimitBucket is one request class in the canonical limit.* tree.
type LimitBucket struct {
	Requests int `yaml:"requests"`
	Window   int `yaml:"window"`
}

// LimitAuthFailures contains the documented shared failed-authentication budget.
type LimitAuthFailures struct {
	Requests       int `yaml:"requests"`
	Window         int `yaml:"window"`
	PrefixRequests int `yaml:"prefix_requests"`
	GlobalRequests int `yaml:"global_requests"`
}

// ActiveRequestLimit resolves the optional override or the CPU-scaled default.
func (c *Config) ActiveRequestLimit() int {
	if c != nil && c.Limit.MaxActiveRequests != nil {
		return *c.Limit.MaxActiveRequests
	}
	return DefaultMaxActiveRequests()
}

// DefaultMaxActiveRequests returns the PART 12 CPU-scaled concurrency limit.
func DefaultMaxActiveRequests() int {
	return defaultActiveRequestLimit(runtime.NumCPU())
}

func defaultActiveRequestLimit(logicalCPUs int) int {
	limit := logicalCPUs * 64
	if limit < 32 {
		return 32
	}
	if limit > 4096 {
		return 4096
	}
	return limit
}

// SetRateLimit updates the runtime compatibility view and canonical config.
func (c *Config) SetRateLimit(value RateLimit) {
	c.Server.RateLimit = value
	c.Limit.Read = LimitBucket{Requests: value.Read.Requests, Window: int(time.Duration(value.Read.Window).Seconds())}
	c.Limit.Write = LimitBucket{Requests: value.Write.Requests, Window: int(time.Duration(value.Write.Window).Seconds())}
	c.Limit.Health = LimitBucket{Requests: value.Health.Requests, Window: int(time.Duration(value.Health.Window).Seconds())}
	c.Limit.AuthFailures.Requests = value.Auth.Login.Requests
	c.Limit.AuthFailures.Window = int(time.Duration(value.Auth.Login.Window).Seconds())
	c.Limit.GlobalBurst = value.GlobalBurst
	if c.Limit.AuthFailures.PrefixRequests == 0 {
		c.Limit.AuthFailures.PrefixRequests = 20
	}
	if c.Limit.AuthFailures.GlobalRequests == 0 {
		c.Limit.AuthFailures.GlobalRequests = 1000
	}
}

// ApplyLimitSettings projects canonical YAML settings into the runtime view.
func (c *Config) ApplyLimitSettings() {
	c.Server.RateLimit.Read = RateBucket{Requests: c.Limit.Read.Requests, Window: Duration(time.Duration(c.Limit.Read.Window) * time.Second)}
	c.Server.RateLimit.Write = RateBucket{Requests: c.Limit.Write.Requests, Window: Duration(time.Duration(c.Limit.Write.Window) * time.Second)}
	c.Server.RateLimit.Health = RateBucket{Requests: c.Limit.Health.Requests, Window: Duration(time.Duration(c.Limit.Health.Window) * time.Second)}
	c.Server.RateLimit.GlobalBurst = c.Limit.GlobalBurst
	c.Server.RateLimit.Auth.Login = RateBucket{Requests: c.Limit.AuthFailures.Requests, Window: Duration(time.Duration(c.Limit.AuthFailures.Window) * time.Second)}
	c.Server.Limits.MaxBodySize = c.Limit.MaxBodySize
	c.Server.Limits.ReadTimeout = c.Limit.ReadTimeout
	c.Server.Limits.WriteTimeout = c.Limit.WriteTimeout
	c.Server.Limits.IdleTimeout = c.Limit.IdleTimeout
}

// I18n holds server.i18n.* per PART 12 "Internationalization" and
// PART 31 "I18N & A11Y". redxt ships translations for all 7 supported
// languages (src/common/i18n) in every build; this section only
// controls which of them are offered and how the active one is
// selected, never which strings exist.
type I18n struct {
	// Enabled turns on language selection (query param, cookie,
	// Accept-Language). When false every request renders in
	// DefaultLanguage regardless of visitor preference.
	Enabled bool `yaml:"enabled"`
	// DefaultLanguage is the language used when no visitor preference
	// is detected.
	DefaultLanguage string `yaml:"default_language"`
	// Supported lists the language tags this deployment offers,
	// server.i18n.available_languages in server.yml. A visitor
	// requesting a language outside this list falls back to
	// FallbackLanguage, never an error.
	Supported []string `yaml:"available_languages"`
	// FallbackLanguage is used when the active language is missing a
	// key, or when a requested language isn't in Supported. Per PART
	// 31 this is always resolvable — src/common/i18n additionally
	// guarantees an English fallback beneath this one.
	FallbackLanguage string `yaml:"fallback_language"`
	// CookieName is the cookie `?lang=` persists the visitor's choice
	// to.
	CookieName string `yaml:"cookie_name"`
	// CookieMaxAge is how long the language cookie lives.
	CookieMaxAge Duration `yaml:"cookie_max_age"`
}

// Cache holds server.cache.* per PART 12 "Cache Configuration".
// Clustered and mixed-mode deployments require valkey or redis; a
// single instance runs on the in-process memory driver.
type Cache struct {
	// Type selects the driver: none, memory, valkey, redis.
	Type string `yaml:"type"`
	// URL is the full connection URL. It takes precedence over the
	// individual host, port, and password settings.
	URL string `yaml:"url,omitempty"`
	// Host is the cache server hostname or a Unix socket URL.
	Host string `yaml:"host"`
	// Port is the cache server port.
	Port int `yaml:"port"`
	// Username is the ACL username (Redis 6 and later).
	Username string `yaml:"username"`
	// Password is the cache server password.
	Password string `yaml:"password,omitempty"`
	// DB is the numbered logical database.
	DB int `yaml:"db"`
	// TLS enables a TLS connection to the cache server.
	TLS bool `yaml:"tls"`
	// TLSSkipVerify disables certificate verification.
	TLSSkipVerify bool `yaml:"tls_skip_verify"`
	// TLSCA, TLSCert, and TLSKey name private TLS files below the
	// resolved config SSL directory.
	TLSCA   string `yaml:"tls_ca"`
	TLSCert string `yaml:"tls_cert"`
	TLSKey  string `yaml:"tls_key"`
	// PoolSize is the maximum number of pooled connections.
	PoolSize int `yaml:"pool_size"`
	// MinIdle is the minimum number of idle connections kept open.
	MinIdle int `yaml:"min_idle"`
	// Timeout bounds a single cache operation.
	Timeout Duration `yaml:"timeout"`
	// Prefix namespaces every key to avoid cross-application
	// collisions.
	Prefix string `yaml:"prefix"`
	// TTL is the default entry lifetime.
	TTL Duration `yaml:"ttl"`
	// Cluster enables Valkey/Redis cluster mode.
	Cluster bool `yaml:"cluster"`
	// ClusterNodes lists the cluster seed nodes.
	ClusterNodes []string `yaml:"cluster_nodes"`
}

// Logs holds top-level log.* per AI.md PART 12 "Logging".
type Logs struct {
	Dir string `yaml:"dir"`
	// Level is the global log level: debug, info, warn, error.
	Level string `yaml:"level"`
	// Rotate and Keep are the default rotation and retention policies.
	Rotate   string    `yaml:"rotate"`
	Keep     string    `yaml:"keep"`
	Compress bool      `yaml:"compress"`
	Custom   string    `yaml:"custom"`
	Syslog   SyslogLog `yaml:"syslog"`

	Access   AccessLog                             `yaml:"access"`
	Server   LogFile                               `yaml:"server"`
	Error    LogFile                               `yaml:"error"`
	Audit    AuditLog                              `yaml:"audit"`
	Security LogFile                               `yaml:"security"`
	Debug    DebugLog                              `yaml:"debug"`
	Protocol map[string]map[string]ProtocolLogFile `yaml:"protocol"`
}

// RemoteMetrics holds operator-configured outbound metrics sinks.
type RemoteMetrics struct {
	Enabled              bool           `yaml:"enabled"`
	Root                 MetricsRoot    `yaml:"root"`
	AllowUnauthenticated bool           `yaml:"allow_unauthenticated"`
	Prometheus           MetricsService `yaml:"prometheus"`
	Grafana              MetricsService `yaml:"grafana"`
	Loki                 RemoteLoki     `yaml:"loki"`
	IncludeSystem        bool           `yaml:"include_system"`
	IncludeRuntime       bool           `yaml:"include_runtime"`
	DurationBuckets      []float64      `yaml:"duration_buckets"`
	SizeBuckets          []float64      `yaml:"size_buckets"`
	Auth                 MetricsAuth    `yaml:"-"`
}

// MetricsService contains the secret access token for one metrics service.
type MetricsService struct {
	Token string `yaml:"token,omitempty"`
}

// RemoteLoki holds the outbound Loki push configuration.
type RemoteLoki struct {
	Enabled     bool      `yaml:"enabled"`
	Debug       bool      `yaml:"debug"`
	URL         string    `yaml:"url"`
	Tenant      string    `yaml:"tenant"`
	Token       LokiToken `yaml:"token"`
	Username    string    `yaml:"username"`
	Password    string    `yaml:"password"`
	Environment string    `yaml:"environment"`
}

// LokiToken contains the separate push and status endpoint credentials.
type LokiToken struct {
	Push string `yaml:"push,omitempty"`
	Pull string `yaml:"pull,omitempty"`
}

// LogFile is the common shape shared by every log destination.
type LogFile struct {
	// Filename is the log file name inside the resolved log
	// directory.
	Filename string `yaml:"file"`
	// Format selects the output encoding. Valid values vary by log
	// type; see the PART 11 format tables.
	Format string `yaml:"type"`
	// Custom is the format template used when Format is "custom".
	Custom string `yaml:"custom"`
	// Rotate is the rotation policy: never, daily, weekly, monthly,
	// yearly, a size such as 50MB, or a combined "weekly,50MB".
	Rotate string `yaml:"-"`
	// Keep is the retention policy: none, a count, Nd, Nw, Nm, or
	// forever.
	Keep string `yaml:"-"`
}

// ProtocolLogFile contains only the two settings declared for one
// protocol stream; rotation and retention inherit the shared log policy.
type ProtocolLogFile struct {
	Filename string `yaml:"file"`
	Format   string `yaml:"type"`
	Rotate   string `yaml:"-"`
	Keep     string `yaml:"-"`
}

// SyslogLog holds the configured remote syslog sink.
type SyslogLog struct {
	Enabled       bool   `yaml:"enabled"`
	ForwardDebug  bool   `yaml:"forward_debug"`
	Address       string `yaml:"address"`
	Transport     string `yaml:"transport"`
	AppName       string `yaml:"app_name"`
	Facility      string `yaml:"facility"`
	TLSVerifyPeer bool   `yaml:"tls_verify_peer"`
	TLSCAFile     string `yaml:"tls_ca_file"`
	TLSClientCert string `yaml:"tls_client_cert_file"`
	TLSClientKey  string `yaml:"tls_client_key_file"`
}

// AccessLog adds its rotation policy to the common log settings.
type AccessLog struct {
	LogFile `yaml:",inline"`
	Rotate  string `yaml:"rotate"`
}

// AuditLog adds the enable and compress switches to the common log
// settings. The audit log is always JSON so it stays machine
// parseable.
type AuditLog struct {
	// Enabled turns the audit log on.
	Enabled bool `yaml:"enabled"`
	LogFile `yaml:",inline"`
	Rotate  string `yaml:"rotate"`
	Keep    string `yaml:"keep"`
	// Group grants the configured system group read access to the audit log.
	Group string `yaml:"group"`
	// Compress gzips rotated audit logs, which is only useful when
	// Keep retains them.
	Compress string `yaml:"compress"`
}

// DebugLog adds an enable switch to the common log settings, since
// the debug log exists only for troubleshooting.
type DebugLog struct {
	// Enabled turns the debug log on.
	Enabled bool `yaml:"enabled"`
	LogFile `yaml:",inline"`
}

// Database holds server.database.* per PART 10. SQLite is the default
// and needs no configuration; the remaining fields apply only to a
// remote driver.
type Database struct {
	// Type selects the driver: sqlite, libsql, postgres, mysql,
	// mssql, mongodb.
	Type string `yaml:"driver"`
	// URL is a full connection string. When set it takes precedence
	// over the individual host, port, name, user, and password
	// settings.
	URL string `yaml:"url,omitempty"`
	// Host is the database server hostname.
	Host string `yaml:"host"`
	// Port is the database server port.
	Port int `yaml:"port"`
	// Name is the database (or schema) name.
	Name string `yaml:"name"`
	// User is the database username.
	User string `yaml:"user"`
	// Password is the database password.
	Password string `yaml:"password,omitempty"`
	// Token is an optional database-service credential.
	Token string `yaml:"token,omitempty"`
	// SSLMode is the driver-specific TLS mode.
	SSLMode string `yaml:"sslmode"`
	// SSLCA, SSLCert, and SSLKey name private TLS files below the
	// resolved config SSL directory.
	SSLCA   string `yaml:"ssl_ca"`
	SSLCert string `yaml:"ssl_cert"`
	SSLKey  string `yaml:"ssl_key"`
	// MaxOpenConns caps the total open connections.
	MaxOpenConns int `yaml:"max_open_conns"`
	// MaxIdleConns caps the idle connections kept in the pool.
	MaxIdleConns int `yaml:"max_idle_conns"`
	// ConnMaxLifetime retires a connection after this age.
	ConnMaxLifetime Duration `yaml:"conn_max_lifetime"`
	// ConnMaxIdleTime retires an idle connection after this long.
	ConnMaxIdleTime Duration `yaml:"conn_max_idle_time"`
}

// Security holds server.security.* per PART 11 "Cryptographic Keys".
// The encryption key is persisted in secrets.yml, never server.yml.
type Security struct {
	// EncryptionKey is the base64-encoded 32-byte AES-256-GCM key
	// used for every at-rest encryption in the product, including
	// DNSSEC private keys and TOTP secrets. It is generated on first
	// run, kept in secrets.yml, and must never be logged.
	EncryptionKey string `yaml:"encryption_key,omitempty"`
	// EncryptionKeyVersion identifies which key generation encrypted
	// a given ciphertext, so a rotation can decrypt old data during
	// the grace window.
	EncryptionKeyVersion int `yaml:"encryption_key_version,omitempty"`
	// Allowlist contains trusted IP addresses and CIDRs. It never bypasses authentication.
	Allowlist []AllowlistEntry `yaml:"allowlist"`
	// Blocklists configures the public request filter and its downloaded
	// sources. The built-in FireHOL source is not part of ExtraSources.
	Blocklists SecurityBlocklists `yaml:"blocklists"`
	// IPBlock controls automatic and manual IP block lifecycle.
	IPBlock SecurityIPBlock `yaml:"ip_block"`
	// Tokens configures default lifetime, maximum lifetime, and rotation
	// reminders for bearer API tokens.
	Tokens         SecurityTokens  `yaml:"tokens"`
	Reports        SecurityReports `yaml:"reports"`
	AccountLockout AccountLockout  `yaml:"account_lockout"`
	Password       PasswordPolicy  `yaml:"password"`
	MFA            MFAPolicy       `yaml:"mfa"`
}

// MFAPolicy configures the second factors accepted for Server Admin access.
type MFAPolicy struct {
	Enabled bool     `yaml:"enabled"`
	Methods []string `yaml:"methods"`
}

// SecurityIPBlock holds server.security.ip_block.* settings.
type SecurityIPBlock struct {
	Enabled              bool     `yaml:"enabled"`
	Escalation           bool     `yaml:"escalation"`
	FirstDuration        Duration `yaml:"first_duration"`
	MaxDuration          Duration `yaml:"max_duration"`
	HistoryRetentionDays int      `yaml:"history_retention_days"`
}

// AllowlistEntry is an IP address or network trusted by the operator.
type AllowlistEntry struct {
	CIDR        string    `yaml:"cidr" json:"cidr"`
	Description string    `yaml:"description,omitempty" json:"description,omitempty"`
	AddedAt     time.Time `yaml:"-" json:"added_at"`
	AddedBy     string    `yaml:"-" json:"added_by"`
}

// SecurityBlocklists holds the shared IP/domain source settings from AI.md
// PART 7 and the blocklist update contract.
type SecurityBlocklists struct {
	Enabled       bool                      `yaml:"enabled"`
	AutoUpdate    bool                      `yaml:"auto_update"`
	Action        string                    `yaml:"action"`
	RejectMessage string                    `yaml:"reject_message,omitempty"`
	LogBlocked    bool                      `yaml:"log_blocked"`
	ExtraSources  []SecurityBlocklistSource `yaml:"extra_sources"`
}

// SecurityBlocklistSource is one operator-added downloaded feed.
type SecurityBlocklistSource struct {
	ID      string `yaml:"id" json:"id"`
	Type    string `yaml:"type" json:"type"`
	URL     string `yaml:"url" json:"url"`
	Format  string `yaml:"format,omitempty" json:"format"`
	Enabled *bool  `yaml:"enabled,omitempty" json:"enabled"`
}

// PasswordPolicy holds server.security.password.* as specified in PART 11.
type PasswordPolicy struct {
	// MinLength is the shortest permitted password.
	MinLength int `yaml:"min_length"`
	// RequireUppercase requires at least one uppercase character.
	RequireUppercase bool `yaml:"require_uppercase"`
	// RequireLowercase requires at least one lowercase character.
	RequireLowercase bool `yaml:"require_lowercase"`
	// RequireNumber requires at least one digit.
	RequireNumber bool `yaml:"require_number"`
	// RequireSpecial requires at least one non-alphanumeric character.
	RequireSpecial bool `yaml:"require_special"`
	// MaxAgeDays is the maximum password age; zero means no expiry.
	MaxAgeDays int `yaml:"max_age_days"`
	// HistoryCount is how many previous passwords must be remembered.
	HistoryCount int `yaml:"history_count"`
}

// AccountLockout defines the shared rolling thresholds for user and admin
// account authentication failures.
type AccountLockout struct {
	SoftLockAttempts      int      `yaml:"soft_lock_attempts"`
	SoftLockWindow        Duration `yaml:"soft_lock_window"`
	SoftLockDuration      Duration `yaml:"soft_lock_duration"`
	HardLockAttempts      int      `yaml:"hard_lock_attempts"`
	HardLockWindow        Duration `yaml:"hard_lock_window"`
	HardLockDuration      Duration `yaml:"hard_lock_duration"`
	PermanentLockAttempts int      `yaml:"permanent_lock_attempts"`
	PermanentLockWindow   Duration `yaml:"permanent_lock_window"`
}

// SecurityReports controls retention for closed vulnerability reports.
type SecurityReports struct {
	RetentionDays int `yaml:"retention_days"`
}

// SecurityTokens holds server.security.tokens.*.
type SecurityTokens struct {
	// DefaultExpiry sets the lifetime used when token creation omits expiry.
	// Zero means no expiry.
	DefaultExpiry Duration `yaml:"default_expiry"`
	// MaxExpiry is the longest lifetime an API token may be issued with.
	MaxExpiry Duration `yaml:"max_expiry"`
	// RotationReminder is the token age at which admins are reminded to rotate.
	RotationReminder Duration `yaml:"rotation_reminder"`
}

// Healthz holds server.healthz.* per PART 13.
type Healthz struct {
	// Root gates the optional root-level /healthz alias. The canonical
	// route stays /server/healthz whether or not the alias is mounted.
	Root HealthzRoot `yaml:"root"`
}

// HealthzRoot holds server.healthz.root.* per AI.md PART 13 and PART 14.
type HealthzRoot struct {
	// Enabled mounts /healthz on the SAME handler as /server/healthz.
	// It is never a redirect, and it defaults to false.
	Enabled bool `yaml:"enabled"`
}

// Scheduler holds server.scheduler.* per AI.md PART 19. The scheduler
// itself has no enable/disable switch — it always runs — but each
// built-in task can be individually tuned or disabled unless the
// task is marked non-skippable in PART 19's task table.
type Scheduler struct {
	// Timezone names the IANA zone every cron-style schedule below is
	// evaluated in.
	Timezone string `yaml:"timezone"`
	// CatchUpWindow bounds how late a missed task may still run on
	// startup; older misses are skipped rather than run.
	CatchUpWindow Duration `yaml:"catch_up_window"`
	// Tasks holds the per-task overrides keyed by task name (e.g.
	// "backup_daily", "ssl_renewal"). A task absent from this map
	// runs on its documented default schedule.
	Tasks map[string]SchedulerTask `yaml:"tasks"`
}

// SchedulerTask holds one server.scheduler.tasks.{name}.* entry.
type SchedulerTask struct {
	// Description is the localized scheduler-page label for this task.
	Description string `yaml:"description"`
	// Schedule is a cron expression or an "@every"/"@hourly"-style
	// shorthand.
	Schedule string `yaml:"schedule"`
	// Enabled toggles the task. Non-skippable tasks ignore false.
	Enabled bool `yaml:"enabled"`
	// RetryOnFail reschedules a failed run after RetryDelay instead
	// of waiting for the next normal occurrence.
	RetryOnFail bool `yaml:"retry_on_fail"`
	// RetryDelay is how long to wait before a retried run.
	RetryDelay Duration `yaml:"retry_delay"`
	// Timeout bounds one complete task run, including its retries.
	Timeout Duration `yaml:"timeout"`
}

// GeoIP holds the operator-authored country and content rules from
// AI.md PART 20. Database locations and selection are fixed in code.
type GeoIP struct {
	// DenyCountries lists ISO 3166-1 alpha-2 codes to block; every
	// other country is allowed.
	DenyCountries []string `yaml:"deny_countries"`
	// AllowCountries lists ISO 3166-1 alpha-2 codes to allow
	// exclusively. It wins whenever both lists are set.
	AllowCountries []string `yaml:"allow_countries"`
	// UnknownBehavior controls country rules when lookup cannot locate an IP.
	UnknownBehavior string `yaml:"unknown_behavior"`
	// TorBehavior controls country rules for requests reliably identified as Tor.
	TorBehavior string `yaml:"tor_behavior"`
	// ContentRestrictions maps country codes, UNKNOWN, or TOR to stable public content IDs.
	ContentRestrictions map[string][]string `yaml:"content_restrictions"`
	// Presets stores operator-authored country lists for review and reuse.
	Presets map[string][]string `yaml:"presets"`
}

// Metrics is the internal projection used by server handlers for metrics.*.
type Metrics struct {
	// Enabled turns the /server/metrics surface on.
	Enabled bool `yaml:"enabled"`
	// Root gates the optional root-level /metrics alias, mirroring
	// Healthz.Root. The canonical route stays /server/metrics whether
	// or not the alias is mounted.
	Root MetricsRoot `yaml:"root"`
	// Auth holds the per-service bearer tokens and the firewalled
	// escape hatch.
	Auth MetricsAuth `yaml:"auth"`
	// IncludeSystem exports CPU/memory/disk gauges.
	IncludeSystem bool `yaml:"include_system"`
	// IncludeRuntime exports Go runtime gauges (goroutines, GC).
	IncludeRuntime bool `yaml:"include_runtime"`
	// DurationBuckets are the histogram buckets, in seconds, for
	// request-duration metrics.
	DurationBuckets []float64 `yaml:"duration_buckets"`
	// SizeBuckets are the histogram buckets, in bytes, for
	// request/response-size metrics.
	SizeBuckets []float64 `yaml:"size_buckets"`
}

// MetricsRoot holds metrics.root.* per AI.md PART 14/21.
type MetricsRoot struct {
	// Enabled mounts /metrics on the SAME handler as /server/metrics.
	// It is never a redirect, and it defaults to true per PART 14.
	Enabled bool `yaml:"enabled"`
}

// MetricsAuth is the runtime view of the top-level metrics token settings. Every
// metrics route requires a bearer token; there is no unauthenticated
// default outside the explicit escape hatch below.
type MetricsAuth struct {
	// AllowUnauthenticated skips token checks for every metrics
	// service. Only for firewalled internal networks.
	AllowUnauthenticated bool `yaml:"allow_unauthenticated"`
	// Tokens holds the per-service bearer token. An empty entry
	// disables that service's endpoints (403, empty body).
	Tokens MetricsTokens `yaml:"tokens"`
}

// MetricsTokens holds the three per-service bearer tokens.
type MetricsTokens struct {
	Prometheus string `yaml:"prometheus,omitempty"`
	Grafana    string `yaml:"grafana,omitempty"`
	Loki       string `yaml:"loki,omitempty"`
}

// Backup holds server.backup.* per AI.md PART 22.
type Backup struct {
	Encryption BackupEncryption `yaml:"encryption"`
	Compliance BackupCompliance `yaml:"compliance"`
	Retention  BackupRetention  `yaml:"retention"`
	// DiskThreshold is the percentage of the backup filesystem that
	// may be in use before a scheduled backup aborts with
	// backup.skipped_disk_full, per PART 22. Range 1-99.
	DiskThreshold int `yaml:"disk_threshold"`
}

// Restore contains the archive size and expansion limits from AI.md PART 22.
type Restore struct {
	MaxArchiveSize  ByteSize `yaml:"max_archive_size"`
	MaxExpandedSize ByteSize `yaml:"max_expanded_size"`
	MaxFiles        int      `yaml:"max_files"`
	MaxPathLength   int      `yaml:"max_path_length"`
}

// BackupEncryption holds server.backup.encryption.* per PART 22.
type BackupEncryption struct {
	// Enabled encrypts every backup with AES-256-GCM, key derived via
	// Argon2id from the operator-supplied password.
	Enabled bool `yaml:"enabled"`
	// Password is the operator-supplied backup password. It is the only
	// source a scheduled backup has, because backup_daily and
	// backup_hourly run unattended and cannot prompt. PART 22 offers no
	// recovery path: losing it makes every backup taken under it
	// permanently unreadable.
	Password string `yaml:"password,omitempty"`
}

// BackupCompliance holds server.backup.compliance.* per PART 22.
type BackupCompliance struct {
	// Enabled refuses to create an unencrypted backup at all.
	Enabled bool `yaml:"enabled"`
}

// BackupRetention holds server.backup.retention.* per AI.md PART 22.
type BackupRetention struct {
	// MaxBackups is how many daily full backups to keep, 1-365.
	MaxBackups int `yaml:"max_backups"`
	// KeepWeekly is how many Sunday backups to keep, 0-52 (0 disables).
	KeepWeekly int `yaml:"keep_weekly"`
	// KeepMonthly is how many 1st-of-month backups to keep, 0-12.
	KeepMonthly int `yaml:"keep_monthly"`
	// KeepYearly is how many January 1st backups to keep, 0-10.
	KeepYearly int `yaml:"keep_yearly"`
	// MaxTotalSize is a hard cap on total backup volume, as a percent
	// ("10%") or an absolute size ("50G"). Empty/zero disables it.
	// The cap overrides every count limit above.
	MaxTotalSize string `yaml:"max_total_size"`
}

// Update holds server.update.* per AI.md PART 23.
type Update struct {
	// Branch is the release channel: stable, beta, or devel. Legacy
	// rolling-channel names are normalized to devel during validation.
	Branch string `yaml:"branch"`
	// AutoInstall lets the update_check task install and restart
	// automatically instead of only notifying Server Admins.
	AutoInstall bool `yaml:"auto_install"`
	// DeferDays delays a version's eligibility for the scheduled
	// check by this many days after its release; manual commands
	// always see the true latest regardless of this setting.
	DeferDays int `yaml:"defer_days"`
	// CLIMinVersion is the minimum supported CLI version advertised by autodiscover.
	CLIMinVersion string `yaml:"cli_min_version"`
	// AgentMinVersion is the minimum supported agent version advertised by autodiscover.
	AgentMinVersion string `yaml:"agent_min_version"`
}

// Contact holds server.contact.* per PART 12 "Contact Configuration".
// It is the single place that answers "where do server messages go".
type Contact struct {
	// Admin receives administrative notifications and is the
	// fallback for every other role.
	Admin ContactRole `yaml:"admin"`
	// Security receives security reports and vulnerability
	// disclosures.
	Security ContactRole `yaml:"security"`
	// Abuse receives abuse reports.
	Abuse ContactRole `yaml:"abuse"`
	// Support receives contact-form submissions.
	Support ContactRole `yaml:"support"`
	General ContactRole `yaml:"general"`
	DPO     ContactDPO  `yaml:"dpo"`
}

// ContactDPO is public contact metadata whose submissions route through the
// general delivery role when no dedicated recipient is configured.
type ContactDPO struct {
	Email string `yaml:"email"`
	Name  string `yaml:"name"`
}

// ContactRole is one notification recipient: an address plus any
// number of webhook transports.
type ContactRole struct {
	// Email is the recipient address. An empty value falls back to
	// the admin address.
	Email string `yaml:"email"`
	// Webhooks maps a transport name to its endpoint URL.
	Webhooks map[string]string `yaml:"webhooks"`
	// WebhookSecrets holds per-transport signing secrets loaded from
	// secrets.yml and is never serialized to an area file.
	WebhookSecrets map[string]string `yaml:"-"`
}

// Tor holds server.tor.* per PART 12 and PART 32.1. Tor detection is disabled while
// OnionAddress is empty.
type Tor struct {
	// Enabled controls whether the app-scoped hidden service starts.
	Enabled bool `yaml:"enabled"`
	// Expose allows the active onion address to appear in autodiscover.
	Expose bool `yaml:"expose"`
	// OnionAddress is runtime state read from Tor's HiddenServiceDir.
	// It is never persisted in server.yml.
	OnionAddress string `yaml:"-"`
	// ContactEmail is shown on Tor responses. When it is empty no
	// email is shown; the clearnet address is never used as a
	// fallback.
	ContactEmail string `yaml:"contact_email"`

	// Binary overrides tor binary auto-detection with an explicit
	// path. An empty value searches the well-known locations and
	// then $PATH.
	Binary string `yaml:"binary"`
	// StartupTimeout bounds the wait for Tor's control port, in seconds.
	StartupTimeout int `yaml:"startup_timeout"`
	// UseNetwork routes this server's own outbound HTTP through Tor.
	UseNetwork bool `yaml:"use_network"`
	// AllowUserPreference lets an individual request opt in or out of
	// Tor for outbound work, overriding UseNetwork.
	AllowUserPreference bool `yaml:"allow_user_preference"`
	// MaxCircuits caps concurrent circuits, 1-128.
	MaxCircuits int `yaml:"max_circuits"`
	// CircuitTimeout is the per-circuit build timeout in seconds,
	// 10-300.
	CircuitTimeout int `yaml:"circuit_timeout"`
	// BootstrapTimeout is how long to wait for the Tor network to
	// bootstrap, in seconds, 30-600.
	BootstrapTimeout int `yaml:"bootstrap_timeout"`
	// SafeLogging keeps addresses out of tor's own log.
	SafeLogging bool `yaml:"safe_logging"`
	// MaxStreamsPerCircuit caps streams multiplexed onto one
	// circuit, 10-500.
	MaxStreamsPerCircuit int `yaml:"max_streams_per_circuit"`
	// CloseCircuitOnStreamLimit closes a circuit once it hits
	// MaxStreamsPerCircuit instead of queueing.
	CloseCircuitOnStreamLimit bool `yaml:"close_circuit_on_stream_limit"`
	// BandwidthRate is the sustained rate, "{n} KB" or "{n} MB".
	BandwidthRate string `yaml:"bandwidth_rate"`
	// BandwidthBurst is the burst ceiling in the same units; it must
	// be at least BandwidthRate.
	BandwidthBurst string `yaml:"bandwidth_burst"`
	// MaxMonthlyBandwidth is an accounting cap, "{n} GB", "{n} TB",
	// or "unlimited".
	MaxMonthlyBandwidth string `yaml:"max_monthly_bandwidth"`
	// NumIntroPoints is how many introduction points the hidden
	// service publishes, 3-10.
	NumIntroPoints int `yaml:"num_intro_points"`
	// VirtualPort is the port the .onion address serves on, 1-65535.
	VirtualPort int `yaml:"virtual_port"`
}

// I2P holds server.i2p.* per AI.md PART 32.2. Its default is computed
// from application-container detection; an explicit false is preserved.
type I2P struct {
	// Enabled turns the eepsite on. Its default is true in application
	// containers and false on hosts and in VMs.
	Enabled bool `yaml:"enabled"`
	// Expose allows the active eepsite address to appear in autodiscover.
	Expose bool `yaml:"expose"`
	// Binary overrides i2pd binary auto-detection with an explicit
	// path. Empty searches the well-known locations and then $PATH.
	Binary string `yaml:"binary"`
	// SAMAddress is the external SAM bridge used when no i2pd binary
	// is available.
	SAMAddress string `yaml:"sam_address"`
	// VirtualPort is the port the .b32.i2p address serves on.
	VirtualPort int `yaml:"virtual_port"`
	// InboundLength is the inbound tunnel hop count, 0-7.
	InboundLength int `yaml:"inbound_length"`
	// OutboundLength is the outbound tunnel hop count, 0-7.
	OutboundLength int `yaml:"outbound_length"`
	// InboundQuantity is how many inbound tunnels to keep, 1-16.
	InboundQuantity int `yaml:"inbound_quantity"`
	// OutboundQuantity is how many outbound tunnels to keep, 1-16.
	OutboundQuantity int `yaml:"outbound_quantity"`
	// SignatureType is the destination signature algorithm; 7 is
	// EdDSA-SHA512-Ed25519.
	SignatureType int `yaml:"signature_type"`
}

// Load reads server.yml from the resolved config path, migrating a
// legacy server.yaml if one is present, filling every unset field
// with its default, and validating the result. Invalid values are
// replaced with defaults and recorded in Warnings rather than
// aborting startup. An unparseable file is ignored and its parse error
// is recorded; the file is written back when validation or migration
// changes a parseable document.
func Load(p paths.Paths) (*Config, error) {
	return LoadWithPortFallback(p, 0)
}

// LoadWithPortFallback applies a port selected by the startup-only peek when
// full validation finds server.port missing or invalid.
func LoadWithPortFallback(p paths.Paths, portFallback int) (*Config, error) {
	return loadWithStartupSettings(p, portFallback, nil)
}

func firstRunPersistedPort() int {
	if paths.IsApplicationContainer() {
		return 80
	}
	return RandomUnusedPort()
}

// LoadWithStartupSettings preserves every-start listener overrides while
// validating file layers, then applies the same settings to the loaded config.
func LoadWithStartupSettings(p paths.Paths, settings StartupSettings) (*Config, error) {
	return loadWithStartupSettings(p, settings.HTTPPort, &settings)
}

// LoadReadOnly loads and validates the existing configuration without creating,
// migrating, repairing permissions, or persisting any configuration files.
func LoadReadOnly(p paths.Paths, settings StartupSettings) (*Config, error) {
	return loadWithStartupSettingsMode(p, settings.HTTPPort, &settings, true)
}

func loadWithStartupSettings(p paths.Paths, portFallback int, startupSettings *StartupSettings) (*Config, error) {
	return loadWithStartupSettingsMode(p, portFallback, startupSettings, false)
}

func loadWithStartupSettingsMode(p paths.Paths, portFallback int, startupSettings *StartupSettings, readOnly bool) (*Config, error) {
	cfg := DefaultConfig()
	cfg.ConfigPath.Dir = p.Config
	defaults := DefaultConfig()
	defaults.ConfigPath.Dir = p.Config
	cfg.portFallback = portFallback
	cfg.path = p.ConfigFile
	cfg.readOnlyLoad = readOnly
	cfg.secretsPath = filepath.Join(filepath.Dir(p.ConfigFile), "secrets.yml")
	cfg.sources = make(map[string]string)
	var assetWarnings []string
	var err error
	if !readOnly {
		assetWarnings, err = migrateLegacyBrandingAssets(p.Config, p.Data)
		if err != nil {
			return nil, err
		}
	}
	for _, warning := range assetWarnings {
		cfg.warnf("%s", warning)
	}

	if !readOnly {
		if err := os.MkdirAll(filepath.Dir(p.ConfigFile), 0o750); err != nil {
			return nil, fmt.Errorf("config: create config dir: %w", err)
		}
	}

	if !readOnly {
		migrateLegacyYAML(p.ConfigFile)
	}
	if !readOnly {
		if err := ensureConfigMode(p.ConfigFile); err != nil {
			return nil, fmt.Errorf("config: secure %s: %w", p.ConfigFile, err)
		}
	}

	existed := false
	cfg.firstRun = true
	parseFailed := false
	data, err := os.ReadFile(p.ConfigFile)
	switch {
	case err == nil:
		originalConfigBytes := append([]byte(nil), data...)
		existed = true
		cfg.firstRun = false
		persistedConfig := append([]byte(nil), data...)
		migrated, runtimeConfig, changed, conflicts, migrateErr := migrateLegacyConfigYAMLForLoad(data)
		if migrateErr == nil {
			persistedConfig = migrated
			data = runtimeConfig
		}
		legacyKeysChanged := migrateErr == nil && changed
		var torChanged bool
		data, torChanged, err = migrateLegacyTorYAML(data)
		if err != nil {
			return nil, fmt.Errorf("config: migrate tor settings in %s: %w", p.ConfigFile, err)
		}
		persistedConfig, _, err = migrateLegacyTorYAML(persistedConfig)
		if err != nil {
			return nil, fmt.Errorf("config: migrate tor settings in %s: %w", p.ConfigFile, err)
		}
		var i2pChanged bool
		data, i2pChanged, err = migrateLegacyI2PYAML(data)
		if err != nil {
			return nil, fmt.Errorf("config: migrate i2p settings in %s: %w", p.ConfigFile, err)
		}
		persistedConfig, _, err = migrateLegacyI2PYAML(persistedConfig)
		if err != nil {
			return nil, fmt.Errorf("config: migrate i2p settings in %s: %w", p.ConfigFile, err)
		}
		if legacyKeysChanged || torChanged || i2pChanged {
			if !readOnly {
				cfg.persistLegacyKeyMigration(p.ConfigFile, originalConfigBytes, persistedConfig)
			}
		}
		lowerLayer := cloneConfigForLayer(cfg)
		if err := unmarshalConfigYAML(data, cfg, *defaults, p.ConfigFile); err != nil {
			parseFailed = true
			cfg = DefaultConfig()
			cfg.ConfigPath.Dir = p.Config
			cfg.portFallback = portFallback
			cfg.path = p.ConfigFile
			cfg.secretsPath = filepath.Join(filepath.Dir(p.ConfigFile), "secrets.yml")
			cfg.warnf("ignoring unparseable config %s: %v", p.ConfigFile, err)
		}
		cfg.recordLegacyAliasConflicts(p.ConfigFile, conflicts)
		if !parseFailed {
			validateConfigLayer(cfg, lowerLayer, p.ConfigFile, data, startupConfigShadows(startupSettings))
		}
	case os.IsNotExist(err):
		// First run: the defaults stand as loaded.
	default:
		return nil, fmt.Errorf("config: read %s: %w", p.ConfigFile, err)
	}

	loadAreaDropIns(cfg, filepath.Dir(p.ConfigFile), startupConfigShadows(startupSettings))
	migrateSecrets := hasPersistableSecrets(cfg)
	loadSecrets(cfg, readOnly)
	if !readOnly {
		cfg.applyInitEnv(!existed)
	}
	cfg.applyClusterEnv()
	cfg.applyOutputEnv()
	if startupSettings != nil {
		startupSettings.Apply(cfg)
	}
	if normalizeLibSQLURL(cfg) {
		migrateSecrets = true
	}
	migrateSecrets = migrateSecrets || decryptDNSCredentials(cfg) || backupPasswordNeedsEncryption(cfg) || decryptSAMLPrivateKeys(cfg) || decryptAgentSigningKey(cfg)
	cfg.Validate()
	dnsCredentialsNeedKey := dnsCredentialsNeedEncryptionKey(cfg.Server.SSL.LetsEncrypt.DNSCredentials) && strings.TrimSpace(cfg.Server.Security.EncryptionKey) == ""
	if dnsCredentialsNeedKey {
		cfg.dnsSecretsMigrationDeferred = true
	}
	backupPasswordNeedsKey := cfg.Server.Backup.Encryption.Password != "" && strings.TrimSpace(cfg.Server.Security.EncryptionKey) == ""
	if backupPasswordNeedsKey {
		cfg.backupSecretsMigrationDeferred = true
	}
	samlPrivateKeysNeedKey := len(generatedSAMLPrivateKeyEntries(cfg.Server.Auth.SAML.Providers)) > 0 && strings.TrimSpace(cfg.Server.Security.EncryptionKey) == ""
	if samlPrivateKeysNeedKey {
		cfg.samlSecretsMigrationDeferred = true
	}
	cfg.snapshot, err = cloneConfigSnapshot(cfg)
	if err != nil {
		return nil, fmt.Errorf("config: snapshot loaded configuration: %w", err)
	}
	saveRequired := !readOnly && !parseFailed && (!existed || migrateSecrets)
	if saveRequired && (!migrateSecrets || !cfg.secretsWriteBlocked) && !dnsCredentialsNeedKey && !backupPasswordNeedsKey && !samlPrivateKeysNeedKey {
		if err := cfg.Save(); err != nil {
			return nil, fmt.Errorf("config: save %s: %w", p.ConfigFile, err)
		}
	}
	if !readOnly && migrateSecrets && !cfg.secretsWriteBlocked && !dnsCredentialsNeedKey {
		for _, path := range cfg.dropInPaths {
			if _, err := migrateDropInSecrets(path); err != nil {
				cfg.warnf("could not migrate secrets from config drop-in %s: %v", path, err)
			}
		}
	}

	return cfg, nil
}

func (c *Config) persistLegacyKeyMigration(path string, original, migrated []byte) bool {
	if err := writePrivateAtomic(path+".bak", original, ".config-migration-backup-*"); err != nil {
		c.warnf("could not back up legacy configuration %s; using migrated values for this run: %v", path, err)
		return false
	}
	if err := writePrivateAtomic(path, migrated, ".config-migration-*"); err != nil {
		c.warnf("could not rewrite legacy configuration %s; using migrated values for this run: %v", path, err)
		return false
	}
	return true
}

// migrateLegacyTorYAML moves the former top-level tor block in place and
// drops its persisted onion address, which is runtime state.
func migrateLegacyTorYAML(data []byte) ([]byte, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return data, false, nil
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return data, false, nil
	}
	root := document.Content[0]
	legacy, legacyIndex, hasLegacy := mappingValue(root, "tor")
	if !hasLegacy || legacy.Kind != yaml.MappingNode {
		return data, false, nil
	}
	server, _, hasServer := mappingValue(root, "server")
	if hasServer && server.Kind != yaml.MappingNode {
		return data, false, nil
	}
	if server == nil {
		server = ensureYAMLMap(root, "server")
	}
	if _, _, alreadyCanonical := mappingValue(server, "tor"); alreadyCanonical {
		return data, false, nil
	}
	value := cloneYAMLNode(legacy)
	if _, onionIndex, hasOnion := mappingValue(value, "onion_address"); hasOnion {
		removeMappingEntry(value, onionIndex)
	}
	setMappingValue(server, "tor", value)
	removeMappingEntry(root, legacyIndex)
	encoded, err := yaml.Marshal(root)
	return encoded, true, err
}

// migrateLegacyI2PYAML moves the top-level i2p block into the server area,
// matching the canonical in-memory configuration path.
func migrateLegacyI2PYAML(data []byte) ([]byte, bool, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return data, false, nil
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return data, false, nil
	}
	root := document.Content[0]
	legacy, legacyIndex, hasLegacy := mappingValue(root, "i2p")
	if !hasLegacy || legacy.Kind != yaml.MappingNode {
		return data, false, nil
	}
	server, _, hasServer := mappingValue(root, "server")
	if hasServer && server.Kind != yaml.MappingNode {
		return data, false, nil
	}
	if server == nil {
		server = ensureYAMLMap(root, "server")
	}
	if _, _, alreadyCanonical := mappingValue(server, "i2p"); alreadyCanonical {
		return data, false, nil
	}
	setMappingValue(server, "i2p", cloneYAMLNode(legacy))
	removeMappingEntry(root, legacyIndex)
	encoded, err := yaml.Marshal(root)
	return encoded, true, err
}

// PersistedMode reports the server.mode value stored in server.yml
// without creating, validating, or rewriting the file. Startup needs the
// persisted mode before the logger exists, which is earlier than Load
// may run, and Load's side effects are unacceptable at that point. A
// missing, unreadable, unparsable, or invalid file yields "".
func PersistedMode(p paths.Paths) string {
	data, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		return ""
	}
	var probe struct {
		Server struct {
			Mode string `yaml:"mode"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return ""
	}
	value := strings.ToLower(strings.TrimSpace(probe.Server.Mode))
	if !containsFold(ValidModes, value) {
		return ""
	}
	return value
}

// SetMode persists server.mode, backing `--maintenance mode <mode>`.
func SetMode(cfg *Config, value string) error {
	value = strings.ToLower(strings.TrimSpace(value))
	if !containsFold(ValidModes, value) {
		return fmt.Errorf("config: invalid mode %q: must be production or development", value)
	}
	cfg.Server.Mode = value
	return cfg.Save()
}

// Warnings returns every validation message recorded during Load, in
// the order the values were checked. Each entry names the setting,
// the rejected value, and the default that replaced it.
func (c *Config) Warnings() []string {
	out := make([]string, len(c.warnings))
	copy(out, c.warnings)
	return out
}

// ConfigConflict reports whether conflicting legacy aliases were skipped.
func (c *Config) ConfigConflict() bool {
	return c != nil && c.configConflict
}

func (c *Config) recordLegacyAliasConflicts(source string, conflicts []legacyAliasConflict) {
	for _, conflict := range conflicts {
		c.configConflict = true
		c.warnf("conflicting legacy keys %s and %s in %s; using built-in defaults", conflict.LeftKey, conflict.RightKey, source)
	}
}

// StartupErrors returns startup errors recorded for security-sensitive
// environment settings. Secret values are never included.
func (c *Config) StartupErrors() []string {
	if c == nil {
		return nil
	}
	out := make([]string, len(c.startupErrors))
	copy(out, c.startupErrors)
	return out
}

// ClusterAPIKey returns the transient automation key read from the process
// environment. It is never part of the saved YAML configuration.
func (c *Config) ClusterAPIKey() string {
	if c == nil {
		return ""
	}
	return c.clusterAPIKey
}

// ClusterAPIServer returns the transient primary URL read from the process
// environment. It is never part of the saved YAML configuration.
func (c *Config) ClusterAPIServer() string {
	if c == nil {
		return ""
	}
	return c.clusterAPIServer
}

// SecretsUnavailable reports whether an existing secrets file could not be
// read safely. Callers must fail closed instead of generating replacements.
func (c *Config) SecretsUnavailable() bool {
	return c != nil && c.secretsUnavailable
}

// SecretsFile returns the configured private secrets file path.
func (c *Config) SecretsFile() string {
	if c == nil {
		return ""
	}
	if c.secretsPath != "" {
		return c.secretsPath
	}
	if c.path == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.path), "secrets.yml")
}

// SecretsErrorLine returns the parser line for an unreadable secrets file,
// or zero when the failure did not identify a line.
func (c *Config) SecretsErrorLine() int {
	if c == nil {
		return 0
	}
	return c.secretsErrorLine
}

// warnf records a validation warning.
func (c *Config) warnf(format string, args ...any) {
	c.warnings = append(c.warnings, fmt.Sprintf(format, args...))
}

// migrateLegacyYAML renames a legacy server.yaml to server.yml on
// startup, per the PART 5 configuration-file migration rule. An
// existing server.yml always wins.
func migrateLegacyYAML(ymlPath string) {
	if len(ymlPath) < len("yml") {
		return
	}
	legacy := ymlPath[:len(ymlPath)-len("yml")] + "yaml"
	if _, err := os.Stat(ymlPath); err == nil {
		return
	}
	if _, err := os.Stat(legacy); err != nil {
		return
	}
	_ = os.Rename(legacy, ymlPath)
}

// APIBasePath returns the versioned API prefix, "/api/" plus the
// configured version segment. AI.md PART 14 forbids hardcoding "v1"
// anywhere in the code, so every route builder starts from here.
func (c *Config) APIBasePath() string {
	v := c.Server.APIVersion
	if v == "" {
		v = DefaultAPIVersion
	}
	return "/api/" + v
}

// DNSAddress returns the dedicated DNS address or the server address when
// the DNS listener has no explicit bind address.
func (c *Config) DNSAddress() string {
	if address := strings.TrimSpace(c.DNS.Address); address != "" {
		return unbracketAddress(address)
	}
	return c.Server.Listen
}

// DoTAddress returns the dedicated DoT address or the DNS listener address.
func (c *Config) DoTAddress() string {
	if address := strings.TrimSpace(c.DNS.DoT.Address); address != "" {
		return unbracketAddress(address)
	}
	return c.DNSAddress()
}

// DoQAddress returns the dedicated DoQ address or the DNS listener address.
func (c *Config) DoQAddress() string {
	if address := strings.TrimSpace(c.DNS.DoQ.Address); address != "" {
		return unbracketAddress(address)
	}
	return c.DNSAddress()
}

// TFTPAddress returns the dedicated TFTP address or the server listen address.
func (c *Config) TFTPAddress() string {
	if address := strings.TrimSpace(c.TFTP.Address); address != "" {
		return unbracketAddress(address)
	}
	return c.Server.Listen
}

// DHCPv4Address returns the family listener address or the server listen address.
func (c *Config) DHCPv4Address() string {
	if address := strings.TrimSpace(c.DHCPv4.Address); address != "" {
		return unbracketAddress(address)
	}
	if strings.Contains(c.Server.Listen, ":") {
		return "0.0.0.0"
	}
	return c.Server.Listen
}

// DHCPv6Address returns the family listener address or the server listen address.
func (c *Config) DHCPv6Address() string {
	if address := strings.TrimSpace(c.DHCPv6.Address); address != "" {
		return unbracketAddress(address)
	}
	if net.ParseIP(unbracketAddress(c.Server.Listen)) != nil && !strings.Contains(unbracketAddress(c.Server.Listen), ":") {
		return "::"
	}
	return c.Server.Listen
}

func unbracketAddress(address string) string {
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		return address[1 : len(address)-1]
	}
	return address
}

// AdminBasePath returns the admin panel prefix, "/server/" plus the
// configured admin path segment, per AI.md PART 17.
func (c *Config) AdminBasePath() string {
	p := c.Server.AdminPath
	if p == "" {
		p = DefaultAdminPath
	}
	return "/server/" + p
}

// HTTPSPort returns the port the TLS listener should bind, or zero when
// this instance serves plain HTTP only. AI.md PART 15 makes port 443
// HTTPS-only on its own, lets ssl.enabled force TLS on any single port,
// and treats a configured ssl.port as the HTTPS half of a dual pair.
func (c *Config) HTTPSPort() int {
	if c.Server.SSL.Port > 0 {
		return c.Server.SSL.Port
	}
	if c.Server.Port == 443 || c.Server.SSL.Enabled {
		return c.Server.Port
	}
	return 0
}

// HTTPPort returns the port the plaintext listener should bind, or zero
// when the instance is HTTPS-only.
func (c *Config) HTTPPort() int {
	if c.Server.SSL.Port > 0 {
		return c.Server.Port
	}
	if c.Server.Port == 443 || c.Server.SSL.Enabled {
		return 0
	}
	return c.Server.Port
}

// Save atomically writes the current configuration to its private path.
func (c *Config) Save() error {
	if c.clusterWriteMu != nil {
		c.clusterWriteMu.Lock()
		defer c.clusterWriteMu.Unlock()
	}
	if err := c.validateConfigChangesWritable(); err != nil {
		return err
	}
	if c.secretsPath == "" {
		c.secretsPath = filepath.Join(filepath.Dir(c.path), "secrets.yml")
	}
	secrets := persistableSecretValues(c)
	if err := protectDNSCredentialValues(c, secrets); err != nil {
		return err
	}
	if err := protectBackupPasswordValue(c, secrets); err != nil {
		return err
	}
	if err := protectSAMLPrivateKeyValues(c, secrets); err != nil {
		return err
	}
	if err := protectAgentSigningKey(c, secrets); err != nil {
		return err
	}
	if c.clusterSecretWriter != nil {
		values, err := c.ClusterSecretValues()
		if err != nil {
			return err
		}
		if err := c.clusterSecretWriter(values); err != nil {
			return fmt.Errorf("config: publish cluster secrets: %w", err)
		}
	}
	var remove [][]string
	remove = append(remove, []string{"server", "ssl", "letsencrypt", "dns_credentials", "DNSUPDATE_TSIG_FILE"})
	remove = append(remove,
		[]string{"server", "metrics", "auth", "tokens", "prometheus"},
		[]string{"server", "metrics", "auth", "tokens", "grafana"},
		[]string{"server", "metrics", "auth", "tokens", "loki"},
		[]string{"logs", "loki", "auth_bearer_token"},
		[]string{"server", "logs", "loki", "auth_bearer_token"},
	)
	if !databaseStringHasCredential(c.Server.Database.URL) {
		remove = append(remove, []string{"server", "database", "url"})
	}
	if !urlHasCredential(c.Server.Cache.URL) {
		remove = append(remove, []string{"server", "cache", "url"})
	}
	if _, err := os.Stat(c.secretsPath); os.IsNotExist(err) {
		remove = nil
	}
	if len(secrets) > 0 || (len(remove) > 0 && !c.secretsWriteBlocked) {
		if c.secretsWriteBlocked {
			return fmt.Errorf("config: cannot migrate secrets while %s is unparseable", c.secretsPath)
		}
		if err := saveSecretValues(c.secretsPath, secrets, remove...); err != nil {
			return err
		}
	}
	if err := c.saveConfigChanges(); err != nil {
		return err
	}
	if c.dnsSecretsMigrationDeferred || c.backupSecretsMigrationDeferred || c.samlSecretsMigrationDeferred {
		for _, path := range c.dropInPaths {
			if _, err := migrateDropInSecrets(path); err != nil {
				c.warnf("could not migrate secrets from config drop-in %s: %v", path, err)
			}
		}
		c.dnsSecretsMigrationDeferred = false
		c.backupSecretsMigrationDeferred = false
		c.samlSecretsMigrationDeferred = false
	}
	for _, path := range append([]string{c.path}, c.dropInPaths...) {
		if _, err := migrateDropInSecrets(path); err != nil {
			return fmt.Errorf("config: move credentials from %s: %w", path, err)
		}
	}
	c.firstRun = false
	var err error
	c.snapshot, err = cloneConfigSnapshot(c)
	if err != nil {
		return fmt.Errorf("config: snapshot saved configuration: %w", err)
	}
	return nil
}

func ensureConfigMode(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("expected a regular file, got %s", info.Mode().Type())
	}
	if info.Mode().Perm() != 0o600 {
		return os.Chmod(path, 0o600)
	}
	return nil
}

// Path returns the resolved server.yml location this Config was
// loaded from.
func (c *Config) Path() string {
	return c.path
}

// SetPath overrides the location this Config saves to. It exists for
// tests and for the first-run bootstrap, which resolves the path
// before the directory layout is known.
func (c *Config) SetPath(path string) {
	c.path = path
	c.secretsPath = filepath.Join(filepath.Dir(path), "secrets.yml")
}
