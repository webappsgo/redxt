// Package config loads, validates, and persists redxt's server.yml
// configuration.
//
// It implements AI.md PART 5 (Configuration) for the file location,
// unknown-key removal, and the random 64000-64999 first-run port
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
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/webappsgo/redxt/src/paths"
)

// Config is the full in-memory server.yml document.
type Config struct {
	Server        Server            `yaml:"server"`
	I2P           I2P               `yaml:"i2p"`
	Tor           Tor               `yaml:"tor"`
	DNS           DNS               `yaml:"dns"`
	DHCPv4        DHCP              `yaml:"dhcpv4"`
	DHCPv6        DHCP              `yaml:"dhcpv6"`
	TFTP          TFTP              `yaml:"tftp"`
	ConfigPath    ConfigDirectory   `yaml:"-"`
	Data          Data              `yaml:"data,omitempty"`
	CachePath     ConfigDirectory   `yaml:"cache,omitempty"`
	Logs          Logs              `yaml:"logging,omitempty"`
	Metrics       RemoteMetrics     `yaml:"metric,omitempty"`
	Terminal      Output            `yaml:"terminal,omitempty"`
	BackupPath    BackupSettings    `yaml:"backup,omitempty"`
	Web           Web               `yaml:"web,omitempty"`
	Announcements SiteAnnouncements `yaml:"announcements,omitempty"`
	Limit         LimitSettings     `yaml:"limit,omitempty"`
	CLI           CLI               `yaml:"cli,omitempty"`
	DB            DBSettings        `yaml:"db"`
	Auth          ExternalAuth      `yaml:"auth,omitempty"`
	SEO           SEO               `yaml:"seo,omitempty"`
	Branding      Branding          `yaml:"branding,omitempty"`
	SSL           SSL               `yaml:"ssl,omitempty"`
	Compression   Compression       `yaml:"compression,omitempty"`
	Proxy         TrustedProxies    `yaml:"proxy,omitempty"`
	Session       Session           `yaml:"session,omitempty"`
	I18n          I18n              `yaml:"i18n,omitempty"`
	Cluster       ClusterConfig     `yaml:"cluster,omitempty"`
	Security      Security          `yaml:"security,omitempty"`
	MFA           MFAPolicy         `yaml:"mfa,omitempty"`
	Compliance    Compliance        `yaml:"compliance,omitempty"`
	Healthz       Healthz           `yaml:"healthz,omitempty"`
	Contact       Contact           `yaml:"contact,omitempty"`
	User          Users             `yaml:"user,omitempty"`
	Org           Orgs              `yaml:"org,omitempty"`
	Domains       Domains           `yaml:"domains,omitempty"`
	Notify        Notifications     `yaml:"notify,omitempty"`
	Scheduler     Scheduler         `yaml:"scheduler,omitempty"`
	Builds        Builds            `yaml:"builds,omitempty"`
	GeoIP         GeoIP             `yaml:"geoip,omitempty"`
	Maps          Maps              `yaml:"maps,omitempty"`
	Restore       Restore           `yaml:"restore,omitempty"`
	Update        Update            `yaml:"update,omitempty"`
	Privacy       Privacy           `yaml:"privacy,omitempty"`
	Analytics     Tracking          `yaml:"analytics,omitempty"`
	Page          Pages             `yaml:"page,omitempty"`
	Agent         Agents            `yaml:"agent,omitempty"`
	PXE           PXEConfig         `yaml:"pxe,omitempty"`

	// path is the resolved location server.yml was loaded from and
	// will be saved to.
	path                      string
	secretsPath               string
	secretsWriteBlocked       bool
	secretsUnavailable        bool
	secretsErrorLine          int
	dnsSecretWriteDeferred    bool
	backupSecretWriteDeferred bool
	samlSecretWriteDeferred   bool
	dropInPaths               []string
	sources                   map[string]string
	snapshot                  *Config
	firstRun                  bool
	readOnlyLoad              bool
	portFallback              int
	clusterAPIKey             string
	clusterAPIServer          string
	startupErrors             []string
	databaseEnvMissingDriver  bool
	databaseURLListNormalized bool
	databaseURLListRejected   bool
	databaseURLListOriginal   Database
	databaseClusterOriginal   DBClusterSettings
	smtpRuntimeMu             *sync.RWMutex
	smtpRuntimeHost           string
	smtpRuntimePort           int
	smtpRuntimeAvailable      bool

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

func syncConfigPair[T any](root, runtime, baseRoot, baseRuntime *T) {
	if root == nil || runtime == nil || baseRoot == nil || baseRuntime == nil {
		return
	}
	syncConfigValues(reflect.ValueOf(root).Elem(), reflect.ValueOf(runtime).Elem(), reflect.ValueOf(baseRoot).Elem(), reflect.ValueOf(baseRuntime).Elem())
}

func syncConfigValues(root, runtime, baseRoot, baseRuntime reflect.Value) {
	if root.Kind() == reflect.Struct {
		canRecurse := true
		for index := 0; index < root.NumField(); index++ {
			if root.Type().Field(index).PkgPath != "" {
				canRecurse = false
				break
			}
		}
		if canRecurse {
			for index := 0; index < root.NumField(); index++ {
				if strings.Split(root.Type().Field(index).Tag.Get("yaml"), ",")[0] == "-" {
					continue
				}
				syncConfigValues(root.Field(index), runtime.Field(index), baseRoot.Field(index), baseRuntime.Field(index))
			}
			return
		}
	}
	rootChanged := !reflect.DeepEqual(root.Interface(), baseRoot.Interface())
	runtimeChanged := !reflect.DeepEqual(runtime.Interface(), baseRuntime.Interface())
	if rootChanged {
		runtime.Set(cloneConfigValue(root))
	} else if runtimeChanged {
		root.Set(cloneConfigValue(runtime))
	}
}

func detachConfigPair[T any](root, runtime *T) {
	if root != nil {
		*root = cloneConfigValue(reflect.ValueOf(*root)).Interface().(T)
	}
	if runtime != nil {
		*runtime = cloneConfigValue(reflect.ValueOf(*runtime)).Interface().(T)
	}
}

func (c *Config) detachConfigMirrors() {
	detachConfigPair(&c.Auth, &c.Server.Auth)
	detachConfigPair(&c.SEO, &c.Server.SEO)
	detachConfigPair(&c.Branding, &c.Server.Branding)
	detachConfigPair(&c.Announcements, &c.Web.Announcements)
	detachConfigPair(&c.Compression, &c.Server.Compression)
	detachConfigPair(&c.Proxy, &c.Server.TrustedProxies)
	detachConfigPair(&c.Session, &c.Server.Session)
	detachConfigPair(&c.I18n, &c.Server.I18n)
	detachConfigPair(&c.Cluster, &c.Server.Cluster)
	detachConfigPair(&c.Security, &c.Server.Security)
	detachConfigPair(&c.MFA, &c.Server.Security.MFA)
	detachConfigPair(&c.Compliance, &c.Server.Compliance)
	detachConfigPair(&c.Healthz, &c.Server.Healthz)
	detachConfigPair(&c.Contact, &c.Server.Contact)
	detachConfigPair(&c.User, &c.Server.Users)
	detachConfigPair(&c.Org, &c.Server.Orgs)
	detachConfigPair(&c.Domains.CustomDomains, &c.Server.Features.CustomDomains)
	detachConfigPair(&c.Domains.DDNS, &c.Server.Features.DDNS)
	detachConfigPair(&c.Notify, &c.Server.Notifications)
	detachConfigPair(&c.Scheduler, &c.Server.Scheduler)
	detachConfigPair(&c.GeoIP, &c.Server.GeoIP)
	detachConfigPair(&c.SSL, &c.Server.SSL)
	detachConfigPair(&c.Restore, &c.Server.Restore)
	detachConfigPair(&c.Update, &c.Server.Update)
	detachConfigPair(&c.Privacy, &c.Server.Privacy)
	detachConfigPair(&c.Analytics, &c.Server.Tracking)
	detachConfigPair(&c.Page, &c.Server.Pages)
	detachConfigPair(&c.Agent, &c.Server.Agents)
	detachConfigPair(&c.PXE, &c.Server.PXE)
	detachConfigPair(&c.Notify.Email.SMTP.User, &c.Server.Notifications.Email.SMTP.Username)
	detachConfigPair(&c.Notify.Email.SMTP.TLSMode.Mode, &c.Server.Notifications.Email.SMTP.TLS)
	detachConfigPair(&c.SSL.LetsEncrypt.DNS.Provider, &c.Server.SSL.LetsEncrypt.DNSProvider)
	detachConfigPair(&c.SSL.LetsEncrypt.DNS.Credentials, &c.Server.SSL.LetsEncrypt.DNSCredentials)
	detachConfigPair(&c.Page.Contact.CaptchaConfig.Provider, &c.Server.Pages.Contact.Captcha)
	detachConfigPair(&c.Page.Contact.CaptchaConfig.SiteKey, &c.Server.Pages.Contact.CaptchaSiteKey)
	detachConfigPair(&c.Page.Contact.CaptchaConfig.SecretKey, &c.Server.Pages.Contact.CaptchaSecretKey)
	detachConfigPair(&c.Update.MinVersion.CLI, &c.Server.Update.CLIMinVersion)
	detachConfigPair(&c.Update.MinVersion.Agent, &c.Server.Update.AgentMinVersion)
	detachConfigPair(&c.Healthz.RootAlias, &c.Server.Healthz.Root.Enabled)
	detachConfigPair(&c.User.ReservedNames, &c.Server.Users.UsernameBlocklistExtra)
	detachConfigPair(&c.Org.Members.RequireMFA, &c.Server.Orgs.Members.Require2FA)
}

var smtpRuntimeInitMu sync.Mutex

// ConfigDirectory describes the resolved configuration directory for display.
// It is informational and never participates in locating server.yml.
type ConfigDirectory struct {
	Dir string `yaml:"dir,omitempty"`
}

// BackupSettings combines backup storage and policy under backup.*.
type BackupSettings struct {
	Dir           string           `yaml:"dir,omitempty"`
	Encryption    BackupEncryption `yaml:"encryption,omitempty"`
	Compliance    BackupCompliance `yaml:"compliance,omitempty"`
	Retention     BackupRetention  `yaml:"retention,omitempty"`
	DiskThreshold int              `yaml:"disk_threshold,omitempty"`
}

// Domains contains the canonical domains.* settings for PART 36.
type Domains struct {
	CustomDomains `yaml:",inline"`
	DDNS          DDNSProvider `yaml:"ddns,omitempty"`
}

// Builds contains the restricted outbound proxy available to build jobs.
type Builds struct {
	EgressProxy      string `yaml:"egress_proxy,omitempty"`
	EgressProxyToken string `yaml:"egress_proxy_token,omitempty"`
}

// Maps contains the optional map provider settings declared by PART 5.
type Maps struct {
	Provider    string `yaml:"provider,omitempty"`
	TileURL     string `yaml:"tile_url,omitempty"`
	Attribution string `yaml:"attribution,omitempty"`
	Proxy       bool   `yaml:"proxy,omitempty"`
	GeocoderURL string `yaml:"geocoder_url,omitempty"`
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
	Enabled bool `yaml:"-"`
	// Address overrides server.address when a separate DNS interface is needed.
	Address string `yaml:"address,omitempty"`
	// Port is the standard DNS port unless an operator explicitly overrides it.
	Port int `yaml:"port"`
	// QueryLogRetentionDays bounds local DNS query-audit retention.
	QueryLogRetentionDays int `yaml:"query_log_retention_days"`
	// Dnstap controls optional local Frame Streams export of DNS exchanges.
	Dnstap DNSDnstap `yaml:"dnstap"`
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

// DNSDnstap configures the optional local dnstap consumer socket.
type DNSDnstap struct {
	Enabled bool   `yaml:"enabled"`
	Socket  string `yaml:"socket"`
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
	Output Output `yaml:"-"`
	// Token is the built-in operator credential. It is stored only in
	// secrets.yml and is never written to server.yml.
	Token string `yaml:"operator_token,omitempty"`
	// Mode is the persisted application mode set by `--maintenance mode`
	// per PART 24: production, development, or debug. It sits below the
	// --mode flag and the MODE environment variable in PART 6's chain.
	Mode string `yaml:"mode"`
	// SpecVersion records the AI.md version that established this install.
	SpecVersion string `yaml:"spec_version,omitempty"`
	// Daemonize requests background execution for manual Unix starts.
	Daemonize bool `yaml:"daemonize"`
	// PIDFile controls PID file creation on Unix outside application containers.
	PIDFile bool `yaml:"pid_file"`
	// Listen is the bind address for the HTTP admin/API surface.
	Listen string `yaml:"address"`
	// Port is the HTTP admin/API port, persisted after the first-run
	// random selection described in PART 5.
	Port int `yaml:"port"`
	// FQDN is the operator's primary domain reference. Request URL
	// resolution remains governed by DOMAIN and the request host.
	FQDN string `yaml:"-"`
	// PublicOrigin is the fixed origin used to build links without a request.
	PublicOrigin string `yaml:"public_origin"`
	// BaseURL is the URL path prefix for all routes. Reverse-proxy
	// headers take priority over this value at request time.
	BaseURL string `yaml:"base_path"`
	// ApplicationName is the display title.
	ApplicationName string `yaml:"-"`
	// ApplicationTagline is the display description.
	ApplicationTagline string `yaml:"-"`
	// AdminPath is the URL segment the admin panel is isolated under,
	// mounted as /server/{admin_path}. PART 17 requires this to be
	// configurable rather than fixed.
	AdminPath string `yaml:"admin_path"`
	// Auth holds external authentication provider settings. Provider maps
	// preserve the complete OIDC, LDAP, and SAML schema while secrets are
	// stored separately in secrets.yml.
	Auth ExternalAuth `yaml:"-"`
	// APIVersion is the version segment of every versioned API route,
	// used to build /api/{api_version}/... per PART 14.
	APIVersion string   `yaml:"api_version"`
	SEO        SEO      `yaml:"-"`
	Branding   Branding `yaml:"-"`

	SSL SSL `yaml:"-"`

	Limits         Limits         `yaml:"-"`
	Compression    Compression    `yaml:"-"`
	TrustedProxies TrustedProxies `yaml:"-"`
	Session        Session        `yaml:"-"`
	RateLimit      RateLimit      `yaml:"-"`
	I18n           I18n           `yaml:"-"`
	Cache          Cache          `yaml:"-"`
	Cluster        ClusterConfig  `yaml:"-"`
	Database       Database       `yaml:"-"`
	Security       Security       `yaml:"-"`
	Compliance     Compliance     `yaml:"-"`
	Healthz        Healthz        `yaml:"-"`
	Contact        Contact        `yaml:"-"`
	Users          Users          `yaml:"-"`
	Orgs           Orgs           `yaml:"-"`
	Features       Features       `yaml:"-"`
	Notifications  Notifications  `yaml:"-"`
	Scheduler      Scheduler      `yaml:"-"`
	GeoIP          GeoIP          `yaml:"-"`
	I2P            I2P            `yaml:"-"`
	Metrics        Metrics        `yaml:"-"`
	Backup         Backup         `yaml:"-"`
	Restore        Restore        `yaml:"-"`
	Update         Update         `yaml:"-"`
	Maintenance    Maintenance    `yaml:"-"`
	Tor            Tor            `yaml:"-"`
	Tracking       Tracking       `yaml:"-"`
	Privacy        Privacy        `yaml:"-"`
	Pages          Pages          `yaml:"-"`
	Agents         Agents         `yaml:"-"`
	PXE            PXEConfig      `yaml:"-"`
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
	Theme       string                     `yaml:"theme"`
	Accent      string                     `yaml:"accent"`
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
	TitleSeparator string            `yaml:"title_separator"`
	MetaTags       map[string]string `yaml:"meta_tags"`
	Canonical      string            `yaml:"canonical_url"`
	Noindex        bool              `yaml:"noindex"`
	OpenGraph      OpenGraph         `yaml:"opengraph"`
	Twitter        TwitterCard       `yaml:"twitter"`
	Verification   Verification      `yaml:"verification"`
	Sitemap        Sitemap           `yaml:"sitemap"`
	Feed           Feed              `yaml:"feed"`
}

// OpenGraph controls generated OpenGraph metadata.
type OpenGraph struct {
	Enabled  bool   `yaml:"enabled"`
	Image    string `yaml:"image"`
	SiteName string `yaml:"site_name"`
	Type     string `yaml:"-"`
}

// TwitterCard controls generated Twitter card metadata.
type TwitterCard struct {
	Enabled bool   `yaml:"enabled"`
	Card    string `yaml:"card"`
	Site    string `yaml:"site"`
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
	Standards []string `yaml:"standards"`
	GDPR      bool     `yaml:"-"`
	CCPA      bool     `yaml:"-"`
	// HIPAA activates the healthcare security minimums.
	HIPAA bool `yaml:"-"`
	// SOC2 activates the service-organization security minimums.
	SOC2 bool `yaml:"-"`
	// PCIDSS activates the payment-card security minimums.
	PCIDSS   bool `yaml:"-"`
	ISO27001 bool `yaml:"-"`
	FedRAMP  bool `yaml:"-"`
	LGPD     bool `yaml:"-"`
	PIPEDA   bool `yaml:"-"`
	APPI     bool `yaml:"-"`
	PDPA     bool `yaml:"-"`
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

// Tracking configures one optional analytics provider.
type Tracking struct {
	Type string `yaml:"provider"`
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
	MessageIfSold         string `yaml:"message_sold"`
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
	CVE   CVEData   `yaml:"nvd"`
	Trivy TrivyData `yaml:"trivy"`
}

// CVEData configures the NVD JSON feed source.
type CVEData struct {
	URL string `yaml:"url"`
}

// TrivyData configures the optional OCI vulnerability database.
type TrivyData struct {
	Enabled bool   `yaml:"enabled"`
	URL     string `yaml:"url,omitempty"`
	Source  string `yaml:"-"`
}

// Pages groups page-specific settings.
type Pages struct {
	Contact ContactPage `yaml:"contact"`
	Help    HelpPages   `yaml:"help"`
}

// HelpPages holds the project-specific expansion of built-in public help pages.
type HelpPages struct {
	Content string `yaml:"content"`
	MCP     string `yaml:"mcp"`
}

// ContactPage configures the public report/contact form.
type ContactPage struct {
	Enabled          bool            `yaml:"enabled"`
	CaptchaConfig    CaptchaSettings `yaml:"captcha"`
	Captcha          string          `yaml:"-"`
	CaptchaSiteKey   string          `yaml:"-"`
	CaptchaSecretKey string          `yaml:"-"`
	Antispam         ContactAntispam `yaml:"antispam"`
	SuccessMessage   string          `yaml:"success_message"`
}

// CaptchaSettings stores the canonical page.contact.captcha.* keys.
type CaptchaSettings struct {
	Provider  string `yaml:"provider"`
	SiteKey   string `yaml:"site_key,omitempty"`
	SecretKey string `yaml:"secret_key,omitempty"`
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
	PartialSessionTTL Duration           `yaml:"-"`
	OIDC              AuthProviderFamily `yaml:"oidc"`
	LDAP              AuthProviderFamily `yaml:"ldap"`
	SAML              AuthProviderFamily `yaml:"saml"`
}

// AuthProviderFamily stores provider configuration by name.
type AuthProviderFamily struct {
	Enabled   bool             `yaml:"-"`
	Providers []map[string]any `yaml:"providers,omitempty"`
}

// Users holds user.* per AI.md PART 34 "Multi-User".
type Users struct {
	// Enabled turns the Regular User subsystem on. Regular Users are
	// end users; they are never Server Admins and live in their own
	// tables.
	Enabled bool `yaml:"enabled"`
	// UsernameBlocklistExtra adds exact entries to the built-in regular-user
	// username blocklist. It never changes the shared reserved-name list.
	ReservedNames          []string `yaml:"reserved_names"`
	UsernameBlocklistExtra []string `yaml:"-"`

	Registration Registration `yaml:"registration"`
	Auth         UserAuth     `yaml:"auth"`
	Tokens       UserTokens   `yaml:"tokens"`
	Profile      UserProfile  `yaml:"profile"`
}

// Registration holds user.registration.* per PART 34.
type Registration struct {
	// Mode is open, invite, admin_only, or disabled. redxt defaults to
	// invite per IDEA.md, which overrides the spec-wide default of open.
	Mode string `yaml:"mode"`
	// RequireEmailVerification withholds a usable account until the
	// address is confirmed.
	RequireEmailVerification bool `yaml:"require_email_verification"`
	// AllowedDomains restricts signup to these email domains. An empty
	// list allows every domain that is not blocked.
	AllowedDomains []string `yaml:"allowed_email_domains"`
	// BlockedDomains refuses signup from these email domains.
	BlockedDomains []string `yaml:"blocked_email_domains"`
	// InviteExpirationDays is how long an issued invite stays redeemable.
	InviteExpirationDays int `yaml:"invite_expiration_days"`
}

// UserAuth holds user.auth.* per PART 34.
type UserAuth struct {
	// SessionDuration is the absolute lifetime of a user session.
	SessionDuration Duration `yaml:"session_duration"`
	// Allow2FA lets a user enroll a second factor.
	Allow2FA bool `yaml:"allow_2fa"`
	// Require2FA refuses a session until a second factor is enrolled.
	Require2FA bool `yaml:"-"`
	RequireMFA bool `yaml:"require_mfa"`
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

// UserTokens holds user.tokens.* per PART 34.
type UserTokens struct {
	// Enabled lets a user mint personal API tokens.
	Enabled bool `yaml:"enabled"`
	// MaxPerUser caps how many live tokens one user may hold.
	MaxPerUser int `yaml:"max_per_user"`
	// ExpirationDays is the default token lifetime. Zero means the
	// token does not expire on its own.
	ExpirationDays int `yaml:"expiration_days"`
}

// UserProfile holds user.profile.* per PART 34.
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

// Orgs holds org.* per AI.md PART 35 "Organizations".
type Orgs struct {
	// Enabled turns organizations on. PART 35 requires PART 34, so this
	// has no effect while users are disabled.
	Enabled bool `yaml:"-"`

	Creation OrgCreation `yaml:"creation"`
	Profile  OrgProfile  `yaml:"profile"`
	Members  OrgMembers  `yaml:"members"`
	Tokens   OrgTokens   `yaml:"tokens"`
}

// OrgTokens holds org.tokens.* lifetime policy per AI.md PART 35.
type OrgTokens struct {
	// MaxExpiry is the longest lifetime for an organization-owned token.
	MaxExpiry Duration `yaml:"max_expiry"`
}

// OrgCreation holds org.creation.* per PART 35.
type OrgCreation struct {
	// Mode is open, invite, admin_only, or disabled.
	Mode string `yaml:"mode"`
	// MaxPerUser caps how many organizations one user may own. Zero
	// means unlimited. The personal organization does not count.
	MaxPerUser int `yaml:"max_per_user"`
}

// OrgProfile holds org.profile.* per PART 35.
type OrgProfile struct {
	// DefaultVisibility is public or private for a new organization.
	DefaultVisibility string `yaml:"default_visibility"`
}

// OrgMembers holds org.members.* per PART 35.
type OrgMembers struct {
	// DefaultRole is the role a new member receives.
	DefaultRole string `yaml:"default_role"`
	// AllowInvites lets a member below admin invite others.
	AllowInvites bool `yaml:"allow_invites"`
	// Require2FA refuses membership to an account without a second
	// factor enrolled.
	Require2FA bool `yaml:"-"`
	RequireMFA bool `yaml:"require_mfa"`
}

// Features holds domains.* — the optional subsystems that are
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

// CustomDomains holds domains.* per AI.md PART 36.
type CustomDomains struct {
	// MaxDomainsPerUser caps how many domains one user may hold in their
	// personal organization. Zero means unlimited.
	MaxDomainsPerUser int `yaml:"max_per_user"`
	// MaxDomainsPerOrg caps how many domains one shared organization may
	// hold. Zero means unlimited.
	MaxDomainsPerOrg int `yaml:"max_per_org"`
	// RequireSSL refuses to activate a domain without a certificate.
	RequireSSL bool `yaml:"-"`
	// AllowApex permits a registrable apex such as example.com.
	AllowApex bool `yaml:"allow_apex"`
	// AllowSubdomain permits a subdomain such as api.example.com.
	AllowSubdomain bool `yaml:"-"`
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

// Notifications holds notify.* per AI.md PART 18 "Email &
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
	ThresholdPercent int      `yaml:"threshold"`
	Repeat           Duration `yaml:"repeat"`
}

// NotificationsWebUI holds notify.webui.*.
type NotificationsWebUI struct {
	// Position is where a toast is anchored on screen.
	Position string `yaml:"position"`
	// Duration is how long a non-error toast stays visible before it
	// auto-dismisses. An error toast is never auto-dismissed.
	Duration Duration `yaml:"duration"`
	// WarningDuration is how long warning toasts remain visible.
	WarningDuration Duration `yaml:"warning_duration"`
}

// NotificationsEmail holds notify.email.*.
type NotificationsEmail struct {
	SMTP SMTPConfig `yaml:"smtp"`
	From EmailFrom  `yaml:"from"`
	// Events maps each notification event name to whether it sends an
	// email in addition to its WebUI notification. Security-category
	// events are never user-disableable regardless of this map.
	Events map[string]bool `yaml:"events"`
}

// SMTPConfig holds notify.email.smtp.*. An empty Host
// means autodetect at startup; a non-empty Host is tested at startup
// instead.
type SMTPConfig struct {
	Host     string           `yaml:"host"`
	Port     int              `yaml:"port"`
	User     string           `yaml:"user"`
	Password string           `yaml:"password,omitempty"`
	TLSMode  SMTPTransportTLS `yaml:"tls"`
	Username string           `yaml:"-"`
	TLS      string           `yaml:"-"`
}

// SMTPTransportTLS is the canonical SMTP transport mode object.
type SMTPTransportTLS struct {
	Mode string `yaml:"mode"`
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

// EmailFrom holds notify.email.from.*. An empty Name
// falls back to the application name; an empty Email falls back to
// no-reply@{fqdn}.
type EmailFrom struct {
	Name  string `yaml:"name"`
	Email string `yaml:"address"`
}

// SSL holds ssl.* per AI.md PART 15 "SSL/TLS & Let's Encrypt".
// Empty Cert and Key mean the certificate is auto-detected through the
// PART 15 lookup order rather than loaded from a fixed path.
type SSL struct {
	// Enabled forces HTTPS on the configured port. Port 443 implies
	// HTTPS on its own; this setting overrides for any other port.
	Enabled     bool   `yaml:"-"`
	EnabledMode string `yaml:"enabled"`
	// Port is the HTTPS listener port when the server runs a dual
	// HTTP/HTTPS pair, as written `port: "80,443"` on the command line
	// or in server.yml. Zero means no separate HTTPS listener.
	Port int `yaml:"port"`
	// Cert is an optional manual certificate path override.
	Cert string `yaml:"cert"`
	// Key is an optional manual private key path override.
	Key string `yaml:"key"`
	// MinVersion is the lowest negotiated TLS version, TLS1.2 or TLS1.3.
	MinVersion string `yaml:"min_version"`

	LetsEncrypt LetsEncrypt `yaml:"letsencrypt"`
}

// LetsEncrypt holds ssl.letsencrypt.* per PART 15.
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
	DNSProvider    string            `yaml:"-"`
	DNSCredentials map[string]string `yaml:"-"`
	DNS            LetsEncryptDNS    `yaml:"dns"`
}

// LetsEncryptDNS contains the canonical dns-01 provider settings.
type LetsEncryptDNS struct {
	Provider    string            `yaml:"provider"`
	Credentials map[string]string `yaml:"credentials,omitempty"`
}

// Web holds the root web.* policy knobs defined in AI.md PART 15 and 16.
type Web struct {
	// CORS is the Access-Control-Allow-Origin policy. "*" allows all
	// origins; "" disables CORS; other values name origins or keywords.
	CORS          string            `yaml:"cors"`
	Headers       WebHeaders        `yaml:"headers"`
	Robots        Robots            `yaml:"robots"`
	LLMS          LLMS              `yaml:"llms"`
	Announcements SiteAnnouncements `yaml:"-" json:"announcements"`

	HSTS     HSTS        `yaml:"hsts"`
	Reports  WebReports  `yaml:"reports"`
	CSP      CSP         `yaml:"csp"`
	Security WebSecurity `yaml:"security_txt"`
	UI       WebUI       `yaml:"-" json:"ui"`
}

// CSP controls whether the generated Content-Security-Policy is enforced.
type CSP struct {
	Mode              string  `yaml:"mode"`
	ReportsEnabled    bool    `yaml:"-"`
	ReportsSampleRate float64 `yaml:"-"`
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
	HonorGPC                         bool    `yaml:"honor_gpc"`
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

// HSTS holds web.hsts.* per PART 15. The header is emitted only
// when the request was served over TLS.
type HSTS struct {
	// Enabled turns on Strict-Transport-Security.
	Enabled bool `yaml:"enabled"`
	// MaxAge is the max-age directive in seconds.
	MaxAge int `yaml:"max_age"`
	// IncludeSubdomains adds the includeSubDomains directive.
	IncludeSubdomains bool `yaml:"include_subdomains"`
	// Preload adds the preload directive.
	Preload bool `yaml:"preload"`
}

// Limits holds limit.* per PART 12 "Request Limits".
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

// Compression holds compression.* per PART 12 "Response
// Compression".
type Compression struct {
	// Enabled is runtime state derived from Level.
	Enabled bool `yaml:"-"`
	// Level is the gzip compression level, 1 through 9; zero disables compression.
	Level int      `yaml:"level"`
	Types []string `yaml:"-"`
}

// TrustedProxies holds proxy.* per PART 12. Private
// and loopback ranges are always trusted and are never listed here.
type TrustedProxies struct {
	// Additional lists extra IPs, CIDRs, or DNS names to trust as
	// upstream proxies, for proxies on routable networks.
	Additional []string `yaml:"trusted"`
	IPHeader   string   `yaml:"ip_header"`
}

// Session holds session.* per PART 12 "Session Configuration".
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
	MaxAge Duration `yaml:"expiry"`
	// IdleTimeout expires a session after inactivity.
	IdleTimeout Duration `yaml:"idle_timeout"`
}

// RateLimit holds limit.rate.* per PART 12 "Rate Limiting".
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

// AuthRateLimit holds limit.rate.auth.* per PART 12.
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
	Rate              LimitRate    `yaml:"rate"`
	MaxBodySize       ByteSize     `yaml:"max_body_size"`
	MaxActiveRequests *int         `yaml:"max_active_requests,omitempty"`
	Timeout           LimitTimeout `yaml:"timeout"`
}

// LimitRate contains the request counts documented under limit.rate.*.
type LimitRate struct {
	Read         LimitRequestCount `yaml:"read"`
	Write        LimitRequestCount `yaml:"write"`
	Health       LimitRequestCount `yaml:"health"`
	TokenOps     LimitRequestCount `yaml:"token_ops"`
	AuthFailures AuthFailureLimit  `yaml:"auth_failures"`
	Upload       LimitRequestCount `yaml:"upload"`
	PerClientMax int               `yaml:"per_client_max"`
}

// LimitRequestCount holds the configurable request budget for one fixed window.
type LimitRequestCount struct {
	Requests int `yaml:"requests"`
}

// AuthFailureLimit holds the per-IP failed-login budget.
type AuthFailureLimit struct {
	PerIP int `yaml:"per_ip"`
}

// LimitTimeout contains the documented ordinary HTTP read and write limits.
type LimitTimeout struct {
	Read  Duration `yaml:"read"`
	Write Duration `yaml:"write"`
}

// LimitBucket is one request class in the canonical limit.* tree.
type LimitBucket struct {
	Requests int `yaml:"requests"`
	Window   int `yaml:"window"`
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
	c.Limit.Rate.Read.Requests = value.Read.Requests
	c.Limit.Rate.Write.Requests = value.Write.Requests
	c.Limit.Rate.Health.Requests = value.Health.Requests
	c.Limit.Rate.PerClientMax = value.GlobalBurst
	c.Limit.Rate.AuthFailures.PerIP = value.Auth.Login.Requests
	c.ApplyLimitSettings()
}

// ApplyLimitSettings projects canonical YAML settings into the runtime view.
func (c *Config) ApplyLimitSettings() {
	c.Server.RateLimit.Read = RateBucket{Requests: c.Limit.Rate.Read.Requests, Window: Duration(60 * time.Second)}
	c.Server.RateLimit.Write = RateBucket{Requests: c.Limit.Rate.Write.Requests, Window: Duration(60 * time.Second)}
	c.Server.RateLimit.Health = RateBucket{Requests: c.Limit.Rate.Health.Requests, Window: Duration(60 * time.Second)}
	c.Server.RateLimit.GlobalBurst = c.Limit.Rate.PerClientMax
	c.Server.RateLimit.Auth.Login = RateBucket{Requests: c.Limit.Rate.AuthFailures.PerIP, Window: Duration(15 * time.Minute)}
	c.Server.Limits.MaxBodySize = c.Limit.MaxBodySize
	c.Server.Limits.ReadTimeout = c.Limit.Timeout.Read
	c.Server.Limits.WriteTimeout = c.Limit.Timeout.Write
}

// TokenOpsLimit returns the fixed-window runtime view for token operations.
func (c *Config) TokenOpsLimit() LimitBucket {
	return LimitBucket{Requests: c.Limit.Rate.TokenOps.Requests, Window: 900}
}

// UploadLimit returns the fixed-window runtime view for file uploads.
func (c *Config) UploadLimit() LimitBucket {
	return LimitBucket{Requests: c.Limit.Rate.Upload.Requests, Window: 3600}
}

// I18n holds i18n.* per PART 12 "Internationalization" and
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
	// i18n.available_languages in server.yml. A visitor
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

// Cache holds db.cache.* per PART 12 "Cache Configuration".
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
	Username string `yaml:"user"`
	// Password is the cache server password.
	Password string `yaml:"password,omitempty"`
	// DB is the numbered logical database.
	DB int `yaml:"db"`
	// TLS enables a TLS connection to the cache server.
	TLS bool `yaml:"-"`
	// TLSSkipVerify disables certificate verification.
	TLSSkipVerify bool `yaml:"-"`
	// TLSCA, TLSCert, and TLSKey name private TLS files below the
	// resolved config SSL directory.
	TLSCA   string `yaml:"-"`
	TLSCert string `yaml:"-"`
	TLSKey  string `yaml:"-"`
	TLSMode string `yaml:"-"`
	// PoolSize is the maximum number of pooled connections.
	PoolSize int `yaml:"pool_size"`
	// MinIdle is the minimum number of idle connections kept open.
	MinIdle int `yaml:"min_idle"`
	// Timeout bounds a single cache operation.
	Timeout Duration `yaml:"timeout"`
	// Prefix namespaces every key to avoid cross-application
	// collisions.
	Prefix string `yaml:"key_prefix"`
	// TTL is the default entry lifetime.
	TTL Duration `yaml:"ttl"`
	// Cluster enables Valkey/Redis cluster mode.
	Cluster bool `yaml:"cluster"`
	// ClusterNodes lists the cluster seed nodes.
	ClusterNodes []string `yaml:"cluster_nodes"`
}

// Logs holds the canonical logging.* settings from AI.md PART 11.
type Logs struct {
	Dir string `yaml:"dir"`
	// Level is the global log level: debug, info, warn, error.
	Level string `yaml:"level"`
	// Rotate and Keep are the default rotation and retention policies.
	Rotate   string    `yaml:"rotate"`
	Keep     string    `yaml:"retention"`
	Compress bool      `yaml:"compress"`
	Custom   string    `yaml:"-"`
	Syslog   SyslogLog `yaml:"syslog"`

	Access   AccessLog                             `yaml:"access_log"`
	Server   LogFile                               `yaml:"server_log"`
	Error    LogFile                               `yaml:"error_log"`
	Audit    AuditLog                              `yaml:"audit_log"`
	Security SecurityLog                           `yaml:"security_log"`
	Debug    DebugLog                              `yaml:"debug_log"`
	Protocol map[string]map[string]ProtocolLogFile `yaml:"protocol"`
}

// RemoteMetrics holds operator-configured outbound metrics sinks.
type RemoteMetrics struct {
	Enabled              bool           `yaml:"enabled"`
	RootAlias            bool           `yaml:"root_alias"`
	AllowUnauthenticated bool           `yaml:"allow_unauthenticated"`
	Prometheus           MetricsService `yaml:"prometheus"`
	Grafana              MetricsService `yaml:"grafana"`
	Loki                 RemoteLoki     `yaml:"loki"`
	IncludeSystem        bool           `yaml:"include_system"`
	IncludeRuntime       bool           `yaml:"include_runtime"`
	DurationBuckets      []float64      `yaml:"duration_buckets"`
	SizeBuckets          []float64      `yaml:"size_buckets"`
	Auth                 MetricsAuth    `yaml:"-"`
	Root                 MetricsRoot    `yaml:"-"`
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
	PushToken   string    `yaml:"push_token,omitempty"`
	StatusToken string    `yaml:"status_token,omitempty"`
	User        string    `yaml:"user"`
	Token       LokiToken `yaml:"-"`
	Username    string    `yaml:"-"`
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
	Format string `yaml:"-"`
	// Custom is the format template used when Format is "custom".
	Custom string `yaml:"-"`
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
	Format   string `yaml:"format"`
	Rotate   string `yaml:"-"`
	Keep     string `yaml:"-"`
}

// SyslogLog holds the configured remote syslog sink.
type SyslogLog struct {
	Enabled       bool              `yaml:"-"`
	ForwardDebug  bool              `yaml:"debug"`
	Address       string            `yaml:"address"`
	Transport     string            `yaml:"transport"`
	AppName       string            `yaml:"app_name"`
	Facility      string            `yaml:"facility"`
	TLSVerifyPeer bool              `yaml:"-"`
	TLSCAFile     string            `yaml:"-"`
	TLSClientCert string            `yaml:"-"`
	TLSClientKey  string            `yaml:"-"`
	TLS           SyslogTLSSettings `yaml:"tls"`
}

// SyslogTLSSettings contains the canonical logging.syslog.tls.* settings.
type SyslogTLSSettings struct {
	Verify bool   `yaml:"verify"`
	CA     string `yaml:"ca"`
	Cert   string `yaml:"cert"`
	Key    string `yaml:"key"`
}

// AccessLog adds its rotation policy to the common log settings.
type AccessLog struct {
	LogFile `yaml:",inline"`
	Format  string `yaml:"format"`
	Custom  string `yaml:"pattern"`
	Rotate  string `yaml:"rotate"`
}

// SecurityLog adds its accepted output format to the common file settings.
type SecurityLog struct {
	LogFile `yaml:",inline"`
	Format  string `yaml:"format"`
}

// AuditLog adds the required OCSF or CEF format and restricted permissions.
type AuditLog struct {
	// Enabled turns the audit log on.
	Enabled          bool `yaml:"-"`
	LogFile          `yaml:",inline"`
	Format           string `yaml:"format"`
	Rotate           string `yaml:"rotate"`
	Keep             string `yaml:"retention"`
	MaskUsernames    bool   `yaml:"mask_usernames"`
	IncludeUserAgent bool   `yaml:"include_user_agent"`
	// Group grants the configured system group read access to the audit log.
	Group string `yaml:"group"`
	// Compress gzips rotated audit logs, which is only useful when
	// Keep retains them.
	Compress string `yaml:"-"`
}

// DebugLog contains the file destination for troubleshooting output.
type DebugLog struct {
	// Enabled turns the debug log on.
	Enabled bool `yaml:"-"`
	LogFile `yaml:",inline"`
}

// Database holds db.* per PART 10. SQLite is the default
// and needs no configuration; the remaining fields apply only to a
// remote driver.
type Database struct {
	// Type selects the driver: sqlite, libsql, postgres, mysql,
	// mssql.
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
	SSLMode string `yaml:"-"`
	// SSLCA, SSLCert, and SSLKey name private TLS files below the
	// resolved config SSL directory.
	SSLCA   string `yaml:"-"`
	SSLCert string `yaml:"-"`
	SSLKey  string `yaml:"-"`
	// MaxOpenConns caps the total open connections.
	MaxOpenConns int `yaml:"-"`
	// MaxIdleConns caps the idle connections kept in the pool.
	MaxIdleConns int `yaml:"-"`
	// ConnMaxLifetime retires a connection after this age.
	ConnMaxLifetime Duration `yaml:"-"`
	// ConnMaxIdleTime retires an idle connection after this long.
	ConnMaxIdleTime Duration `yaml:"-"`
}

// DatabaseTLSSettings contains the canonical db.tls.* connection keys.
type DatabaseTLSSettings struct {
	Mode string `yaml:"mode"`
	CA   string `yaml:"ca"`
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// DatabasePoolSettings contains the canonical db.pool.* connection keys.
type DatabasePoolSettings struct {
	MaxOpen     int      `yaml:"max_open"`
	MaxIdle     int      `yaml:"max_idle"`
	MaxLifetime Duration `yaml:"max_lifetime"`
	MaxIdleTime Duration `yaml:"max_idle_time"`
}

// CacheTLSSettings contains the canonical db.cache.tls.* connection keys.
type CacheTLSSettings struct {
	Mode string `yaml:"mode"`
	CA   string `yaml:"ca"`
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// DBCacheSettings contains cache connection settings under db.cache.*.
type DBCacheSettings struct {
	Cache `yaml:",inline"`
	TLS   CacheTLSSettings `yaml:"tls"`
}

// DBSettings is the canonical db.* configuration section.
type DBSettings struct {
	Database `yaml:",inline"`
	TLS      DatabaseTLSSettings  `yaml:"tls"`
	Pool     DatabasePoolSettings `yaml:"pool"`
	Cache    DBCacheSettings      `yaml:"cache"`
	Cluster  DBClusterSettings    `yaml:"cluster,omitempty"`
}

func (c *Config) syncDatabaseFromCanonical() {
	if c == nil {
		return
	}
	c.Server.Database = c.DB.Database
	c.Server.Database.SSLMode = c.DB.TLS.Mode
	c.Server.Database.SSLCA = c.DB.TLS.CA
	c.Server.Database.SSLCert = c.DB.TLS.Cert
	c.Server.Database.SSLKey = c.DB.TLS.Key
	c.Server.Database.MaxOpenConns = c.DB.Pool.MaxOpen
	c.Server.Database.MaxIdleConns = c.DB.Pool.MaxIdle
	c.Server.Database.ConnMaxLifetime = c.DB.Pool.MaxLifetime
	c.Server.Database.ConnMaxIdleTime = c.DB.Pool.MaxIdleTime
	c.Server.Cache = c.DB.Cache.Cache
	c.Server.Cache.TLSMode = c.DB.Cache.TLS.Mode
	c.Server.Cache.TLSCA = c.DB.Cache.TLS.CA
	c.Server.Cache.TLSCert = c.DB.Cache.TLS.Cert
	c.Server.Cache.TLSKey = c.DB.Cache.TLS.Key
	c.Logs.Syslog.TLSVerifyPeer = c.Logs.Syslog.TLS.Verify
	c.Logs.Syslog.TLSCAFile = c.Logs.Syslog.TLS.CA
	c.Logs.Syslog.TLSClientCert = c.Logs.Syslog.TLS.Cert
	c.Logs.Syslog.TLSClientKey = c.Logs.Syslog.TLS.Key
	c.Logs.Syslog.Enabled = strings.TrimSpace(c.Logs.Syslog.Address) != ""
}

func (c *Config) syncCanonicalFromDatabase() {
	if c == nil {
		return
	}
	c.DB.Database = c.Server.Database
	c.DB.TLS = DatabaseTLSSettings{Mode: c.Server.Database.SSLMode, CA: c.Server.Database.SSLCA, Cert: c.Server.Database.SSLCert, Key: c.Server.Database.SSLKey}
	c.DB.Pool = DatabasePoolSettings{MaxOpen: c.Server.Database.MaxOpenConns, MaxIdle: c.Server.Database.MaxIdleConns, MaxLifetime: c.Server.Database.ConnMaxLifetime, MaxIdleTime: c.Server.Database.ConnMaxIdleTime}
	c.DB.Database.SSLMode = ""
	c.DB.Database.SSLCA = ""
	c.DB.Database.SSLCert = ""
	c.DB.Database.SSLKey = ""
	c.DB.Database.MaxOpenConns = 0
	c.DB.Database.MaxIdleConns = 0
	c.DB.Database.ConnMaxLifetime = Duration(0)
	c.DB.Database.ConnMaxIdleTime = Duration(0)
	c.DB.Cache = DBCacheSettings{Cache: c.Server.Cache, TLS: CacheTLSSettings{Mode: c.Server.Cache.TLSMode, CA: c.Server.Cache.TLSCA, Cert: c.Server.Cache.TLSCert, Key: c.Server.Cache.TLSKey}}
	c.DB.Cache.Cache.TLS = false
	c.DB.Cache.Cache.TLSSkipVerify = false
	c.DB.Cache.Cache.TLSCA = ""
	c.DB.Cache.Cache.TLSCert = ""
	c.DB.Cache.Cache.TLSKey = ""
	c.DB.Cache.Cache.TLSMode = ""
	c.Logs.Syslog.TLS = SyslogTLSSettings{
		Verify: c.Logs.Syslog.TLSVerifyPeer,
		CA:     c.Logs.Syslog.TLSCAFile,
		Cert:   c.Logs.Syslog.TLSClientCert,
		Key:    c.Logs.Syslog.TLSClientKey,
	}
	c.Logs.Syslog.Enabled = strings.TrimSpace(c.Logs.Syslog.Address) != ""
	c.syncConfigRootsFromServer()
}

func (c *Config) syncConfigRootsToServer() {
	if c == nil {
		return
	}
	c.Server.Auth = c.Auth
	c.Server.SEO = c.SEO
	c.Server.Branding = c.Branding
	c.Web.UI = WebUI{Theme: c.Branding.Theme, Accent: c.Branding.Accent}
	c.Web.Announcements = c.Announcements
	c.Server.ApplicationName = c.Branding.Title
	c.Server.ApplicationTagline = c.Branding.Tagline.Resolve(c.I18n.DefaultLanguage, "")
	c.Server.SSL = c.SSL
	c.Server.SSL.Enabled = strings.EqualFold(strings.TrimSpace(c.SSL.EnabledMode), "true") || strings.EqualFold(strings.TrimSpace(c.SSL.EnabledMode), "auto") && (c.SSL.LetsEncrypt.Enabled || c.SSL.Cert != "")
	c.Server.SSL.LetsEncrypt.DNSProvider = c.SSL.LetsEncrypt.DNS.Provider
	c.Server.SSL.LetsEncrypt.DNSCredentials = cloneStringMap(c.SSL.LetsEncrypt.DNS.Credentials)
	c.Server.Compression = c.Compression
	c.Server.Compression.Enabled = c.Compression.Level > 0
	c.Server.TrustedProxies = c.Proxy
	c.Server.Session = c.Session
	c.Server.I18n = c.I18n
	c.Server.Cluster = c.Cluster
	c.Server.Security = c.Security
	c.Server.Security.MFA = MFAPolicy{AdminRequired: c.MFA.AdminRequired, UserRequired: c.MFA.UserRequired,
		Methods: c.MFA.Methods, Enabled: c.MFA.AdminRequired}
	c.Server.Compliance = complianceForRuntime(c.Compliance)
	c.Server.Healthz = c.Healthz
	c.Server.Contact = c.Contact
	c.Server.Users = c.User
	c.Server.Users.UsernameBlocklistExtra = append([]string(nil), c.User.ReservedNames...)
	c.Server.Orgs = c.Org
	c.Server.Orgs.Members.Require2FA = c.Org.Members.RequireMFA
	c.Server.Features = Features{CustomDomains: c.Domains.CustomDomains, DDNS: c.Domains.DDNS}
	c.Server.Notifications = c.Notify
	c.Server.Notifications.Email.SMTP.Username = c.Notify.Email.SMTP.User
	c.Server.Notifications.Email.SMTP.TLS = c.Notify.Email.SMTP.TLSMode.Mode
	c.Server.Notifications.Email.From.Email = c.Notify.Email.From.Email
	c.Server.Scheduler = c.Scheduler
	c.Server.GeoIP = c.GeoIP
	c.Server.Backup = Backup{Encryption: c.BackupPath.Encryption, Compliance: c.BackupPath.Compliance,
		Retention: c.BackupPath.Retention, DiskThreshold: c.BackupPath.DiskThreshold}
	c.Server.Restore = c.Restore
	c.Server.Update = c.Update
	c.Server.Privacy = c.Privacy
	c.Server.Tracking = c.Analytics
	c.Server.Pages = c.Page
	c.Server.Pages.Contact.Captcha = c.Page.Contact.CaptchaConfig.Provider
	c.Server.Pages.Contact.CaptchaSiteKey = c.Page.Contact.CaptchaConfig.SiteKey
	c.Server.Pages.Contact.CaptchaSecretKey = c.Page.Contact.CaptchaConfig.SecretKey
	c.Server.Update.CLIMinVersion = c.Update.MinVersion.CLI
	c.Server.Update.AgentMinVersion = c.Update.MinVersion.Agent
	c.Server.Healthz.Root = HealthzRoot{Enabled: c.Healthz.RootAlias}
	c.Server.Security.EncryptionKey = c.Security.EncryptionKey
	c.Server.Security.EncryptionKeyVersion = c.Security.EncryptionKeyVersion
	c.Server.Security.EncryptionKeyRotatedAt = c.Security.EncryptionKeyRotatedAt
	c.Server.Agents = c.Agent
	c.Server.PXE = c.PXE
	c.Data.Trivy.Source = c.Data.Trivy.URL
	c.Metrics.Root = MetricsRoot{Enabled: c.Metrics.RootAlias}
	c.Metrics.Loki.Token = LokiToken{Push: c.Metrics.Loki.PushToken, Pull: c.Metrics.Loki.StatusToken}
	c.Metrics.Loki.Username = c.Metrics.Loki.User
	c.Server.Metrics = Metrics{
		Enabled: c.Metrics.Enabled, Root: c.Metrics.Root,
		Auth: MetricsAuth{AllowUnauthenticated: c.Metrics.AllowUnauthenticated, Tokens: MetricsTokens{
			Prometheus: c.Metrics.Prometheus.Token, Grafana: c.Metrics.Grafana.Token, Loki: c.Metrics.Loki.StatusToken,
		}},
		IncludeSystem: c.Metrics.IncludeSystem, IncludeRuntime: c.Metrics.IncludeRuntime,
		DurationBuckets: append([]float64(nil), c.Metrics.DurationBuckets...),
		SizeBuckets:     append([]float64(nil), c.Metrics.SizeBuckets...),
	}
	c.detachConfigMirrors()
}

func (c *Config) syncConfigRootsFromServer() {
	if c == nil {
		return
	}
	if c.snapshot != nil {
		syncConfigPair(&c.Auth, &c.Server.Auth, &c.snapshot.Auth, &c.snapshot.Server.Auth)
		syncConfigPair(&c.SEO, &c.Server.SEO, &c.snapshot.SEO, &c.snapshot.Server.SEO)
		syncConfigPair(&c.Branding, &c.Server.Branding, &c.snapshot.Branding, &c.snapshot.Server.Branding)
		syncConfigPair(&c.Announcements, &c.Web.Announcements, &c.snapshot.Announcements, &c.snapshot.Web.Announcements)
		syncConfigPair(&c.Branding.Theme, &c.Web.UI.Theme, &c.snapshot.Branding.Theme, &c.snapshot.Web.UI.Theme)
		syncConfigPair(&c.Branding.Accent, &c.Web.UI.Accent, &c.snapshot.Branding.Accent, &c.snapshot.Web.UI.Accent)
		syncConfigPair(&c.Compression, &c.Server.Compression, &c.snapshot.Compression, &c.snapshot.Server.Compression)
		syncConfigPair(&c.Proxy, &c.Server.TrustedProxies, &c.snapshot.Proxy, &c.snapshot.Server.TrustedProxies)
		syncConfigPair(&c.Session, &c.Server.Session, &c.snapshot.Session, &c.snapshot.Server.Session)
		syncConfigPair(&c.I18n, &c.Server.I18n, &c.snapshot.I18n, &c.snapshot.Server.I18n)
		syncConfigPair(&c.Cluster, &c.Server.Cluster, &c.snapshot.Cluster, &c.snapshot.Server.Cluster)
		syncConfigPair(&c.Security, &c.Server.Security, &c.snapshot.Security, &c.snapshot.Server.Security)
		syncConfigPair(&c.MFA, &c.Server.Security.MFA, &c.snapshot.MFA, &c.snapshot.Server.Security.MFA)
		syncConfigPair(&c.MFA.AdminRequired, &c.Server.Security.MFA.Enabled, &c.snapshot.MFA.AdminRequired, &c.snapshot.Server.Security.MFA.Enabled)
		syncConfigPair(&c.Compliance, &c.Server.Compliance, &c.snapshot.Compliance, &c.snapshot.Server.Compliance)
		syncConfigPair(&c.Healthz, &c.Server.Healthz, &c.snapshot.Healthz, &c.snapshot.Server.Healthz)
		syncConfigPair(&c.Healthz.RootAlias, &c.Server.Healthz.Root.Enabled, &c.snapshot.Healthz.RootAlias, &c.snapshot.Server.Healthz.Root.Enabled)
		syncConfigPair(&c.Contact, &c.Server.Contact, &c.snapshot.Contact, &c.snapshot.Server.Contact)
		syncConfigPair(&c.User, &c.Server.Users, &c.snapshot.User, &c.snapshot.Server.Users)
		syncConfigPair(&c.User.ReservedNames, &c.Server.Users.UsernameBlocklistExtra, &c.snapshot.User.ReservedNames, &c.snapshot.Server.Users.UsernameBlocklistExtra)
		syncConfigPair(&c.Org, &c.Server.Orgs, &c.snapshot.Org, &c.snapshot.Server.Orgs)
		syncConfigPair(&c.Org.Members.RequireMFA, &c.Server.Orgs.Members.Require2FA, &c.snapshot.Org.Members.RequireMFA, &c.snapshot.Server.Orgs.Members.Require2FA)
		if !reflect.DeepEqual(c.Domains, c.snapshot.Domains) {
			c.Server.Features = Features{CustomDomains: c.Domains.CustomDomains, DDNS: c.Domains.DDNS}
		} else if !reflect.DeepEqual(c.Server.Features, c.snapshot.Server.Features) {
			c.Domains = Domains{CustomDomains: c.Server.Features.CustomDomains, DDNS: c.Server.Features.DDNS}
		}
		syncConfigPair(&c.Notify, &c.Server.Notifications, &c.snapshot.Notify, &c.snapshot.Server.Notifications)
		syncConfigPair(&c.Notify.Email.SMTP.User, &c.Server.Notifications.Email.SMTP.Username, &c.snapshot.Notify.Email.SMTP.User, &c.snapshot.Server.Notifications.Email.SMTP.Username)
		syncConfigPair(&c.Notify.Email.SMTP.TLSMode.Mode, &c.Server.Notifications.Email.SMTP.TLS, &c.snapshot.Notify.Email.SMTP.TLSMode.Mode, &c.snapshot.Server.Notifications.Email.SMTP.TLS)
		syncConfigPair(&c.Scheduler, &c.Server.Scheduler, &c.snapshot.Scheduler, &c.snapshot.Server.Scheduler)
		syncConfigPair(&c.GeoIP, &c.Server.GeoIP, &c.snapshot.GeoIP, &c.snapshot.Server.GeoIP)
		sslModeChanged := c.SSL.EnabledMode != c.snapshot.SSL.EnabledMode
		sslEnabledChanged := c.Server.SSL.Enabled != c.snapshot.Server.SSL.Enabled
		if sslModeChanged {
			c.Server.SSL.EnabledMode = c.SSL.EnabledMode
		} else if sslEnabledChanged {
			if c.Server.SSL.Enabled {
				c.SSL.EnabledMode = "true"
			} else {
				c.SSL.EnabledMode = "false"
			}
		}
		syncConfigPair(&c.SSL, &c.Server.SSL, &c.snapshot.SSL, &c.snapshot.Server.SSL)
		syncConfigPair(&c.SSL.LetsEncrypt.DNS.Provider, &c.Server.SSL.LetsEncrypt.DNSProvider, &c.snapshot.SSL.LetsEncrypt.DNS.Provider, &c.snapshot.Server.SSL.LetsEncrypt.DNSProvider)
		syncConfigPair(&c.SSL.LetsEncrypt.DNS.Credentials, &c.Server.SSL.LetsEncrypt.DNSCredentials, &c.snapshot.SSL.LetsEncrypt.DNS.Credentials, &c.snapshot.Server.SSL.LetsEncrypt.DNSCredentials)
		if !reflect.DeepEqual(c.BackupPath, c.snapshot.BackupPath) {
			c.Server.Backup = Backup{Encryption: c.BackupPath.Encryption, Compliance: c.BackupPath.Compliance,
				Retention: c.BackupPath.Retention, DiskThreshold: c.BackupPath.DiskThreshold}
		} else if !reflect.DeepEqual(c.Server.Backup, c.snapshot.Server.Backup) {
			c.BackupPath.Encryption = c.Server.Backup.Encryption
			c.BackupPath.Compliance = c.Server.Backup.Compliance
			c.BackupPath.Retention = c.Server.Backup.Retention
			c.BackupPath.DiskThreshold = c.Server.Backup.DiskThreshold
		}
		syncConfigPair(&c.Restore, &c.Server.Restore, &c.snapshot.Restore, &c.snapshot.Server.Restore)
		syncConfigPair(&c.Update, &c.Server.Update, &c.snapshot.Update, &c.snapshot.Server.Update)
		syncConfigPair(&c.Update.MinVersion.CLI, &c.Server.Update.CLIMinVersion, &c.snapshot.Update.MinVersion.CLI, &c.snapshot.Server.Update.CLIMinVersion)
		syncConfigPair(&c.Update.MinVersion.Agent, &c.Server.Update.AgentMinVersion, &c.snapshot.Update.MinVersion.Agent, &c.snapshot.Server.Update.AgentMinVersion)
		syncConfigPair(&c.Privacy, &c.Server.Privacy, &c.snapshot.Privacy, &c.snapshot.Server.Privacy)
		syncConfigPair(&c.Analytics, &c.Server.Tracking, &c.snapshot.Analytics, &c.snapshot.Server.Tracking)
		syncConfigPair(&c.Page, &c.Server.Pages, &c.snapshot.Page, &c.snapshot.Server.Pages)
		syncConfigPair(&c.Page.Contact.CaptchaConfig.Provider, &c.Server.Pages.Contact.Captcha, &c.snapshot.Page.Contact.CaptchaConfig.Provider, &c.snapshot.Server.Pages.Contact.Captcha)
		syncConfigPair(&c.Page.Contact.CaptchaConfig.SiteKey, &c.Server.Pages.Contact.CaptchaSiteKey, &c.snapshot.Page.Contact.CaptchaConfig.SiteKey, &c.snapshot.Server.Pages.Contact.CaptchaSiteKey)
		syncConfigPair(&c.Page.Contact.CaptchaConfig.SecretKey, &c.Server.Pages.Contact.CaptchaSecretKey, &c.snapshot.Page.Contact.CaptchaConfig.SecretKey, &c.snapshot.Server.Pages.Contact.CaptchaSecretKey)
		syncConfigPair(&c.Agent, &c.Server.Agents, &c.snapshot.Agent, &c.snapshot.Server.Agents)
		syncConfigPair(&c.PXE, &c.Server.PXE, &c.snapshot.PXE, &c.snapshot.Server.PXE)
		c.syncConfigRootsToServer()
	}
	c.Auth = c.Server.Auth
	c.SEO = c.Server.SEO
	c.Branding = c.Server.Branding
	if c.snapshot == nil || c.Server.ApplicationName != c.snapshot.Server.ApplicationName && c.Server.Branding.Title == c.snapshot.Server.Branding.Title {
		c.Branding.Title = c.Server.ApplicationName
	} else {
		c.Branding.Title = c.Server.Branding.Title
		c.Server.ApplicationName = c.Branding.Title
	}
	c.Web.UI = WebUI{Theme: c.Branding.Theme, Accent: c.Branding.Accent}
	c.Announcements = c.Web.Announcements
	if c.Server.Branding.Tagline.Text == "" && len(c.Server.Branding.Tagline.Translations) == 0 {
		c.Branding.Tagline = LocalizedText{Text: c.Server.ApplicationTagline}
	}
	c.SSL = c.Server.SSL
	if c.SSL.EnabledMode == "" {
		c.SSL.EnabledMode = "auto"
	}
	c.SSL.LetsEncrypt.DNS.Provider = c.Server.SSL.LetsEncrypt.DNSProvider
	c.SSL.LetsEncrypt.DNS.Credentials = cloneStringMap(c.Server.SSL.LetsEncrypt.DNSCredentials)
	c.Compression = c.Server.Compression
	c.Proxy = c.Server.TrustedProxies
	c.Session = c.Server.Session
	c.I18n = c.Server.I18n
	c.Cluster = c.Server.Cluster
	c.Security = c.Server.Security
	c.Security.EncryptionKey = c.Server.Security.EncryptionKey
	c.Security.EncryptionKeyVersion = c.Server.Security.EncryptionKeyVersion
	c.Security.EncryptionKeyRotatedAt = c.Server.Security.EncryptionKeyRotatedAt
	c.Security.MFA = MFAPolicy{}
	c.MFA = c.Server.Security.MFA
	c.MFA.AdminRequired = c.Server.Security.MFA.Enabled
	c.Compliance = complianceForConfig(c.Server.Compliance)
	c.Healthz = c.Server.Healthz
	c.Contact = c.Server.Contact
	c.User = c.Server.Users
	c.User.ReservedNames = append([]string(nil), c.Server.Users.UsernameBlocklistExtra...)
	c.Org = c.Server.Orgs
	c.Org.Members.RequireMFA = c.Server.Orgs.Members.Require2FA
	c.Domains = Domains{CustomDomains: c.Server.Features.CustomDomains, DDNS: c.Server.Features.DDNS}
	c.Notify = c.Server.Notifications
	c.Notify.Email.SMTP.User = c.Server.Notifications.Email.SMTP.Username
	c.Notify.Email.SMTP.TLSMode.Mode = c.Server.Notifications.Email.SMTP.TLS
	c.Notify.Email.From.Email = c.Server.Notifications.Email.From.Email
	c.Scheduler = c.Server.Scheduler
	c.GeoIP = c.Server.GeoIP
	c.BackupPath.Encryption = c.Server.Backup.Encryption
	c.BackupPath.Compliance = c.Server.Backup.Compliance
	c.BackupPath.Retention = c.Server.Backup.Retention
	c.BackupPath.DiskThreshold = c.Server.Backup.DiskThreshold
	c.Restore = c.Server.Restore
	c.Update = c.Server.Update
	c.Update.MinVersion = UpdateMinVersion{CLI: c.Server.Update.CLIMinVersion, Agent: c.Server.Update.AgentMinVersion}
	c.Privacy = c.Server.Privacy
	c.Analytics = c.Server.Tracking
	c.Page = c.Server.Pages
	c.Page.Contact.CaptchaConfig = CaptchaSettings{Provider: c.Server.Pages.Contact.Captcha, SiteKey: c.Server.Pages.Contact.CaptchaSiteKey, SecretKey: c.Server.Pages.Contact.CaptchaSecretKey}
	c.Agent = c.Server.Agents
	c.PXE = c.Server.PXE
	c.Metrics.RootAlias = c.Server.Metrics.Root.Enabled
	c.Metrics.Prometheus.Token = c.Server.Metrics.Auth.Tokens.Prometheus
	c.Metrics.Grafana.Token = c.Server.Metrics.Auth.Tokens.Grafana
	c.Metrics.Loki.StatusToken = c.Server.Metrics.Auth.Tokens.Loki
	c.Metrics.Loki.Token = LokiToken{Push: c.Metrics.Loki.PushToken, Pull: c.Metrics.Loki.StatusToken}
	c.Metrics.Loki.User = c.Metrics.Loki.Username
	c.Healthz.RootAlias = c.Server.Healthz.Root.Enabled
	c.Data.Trivy.URL = c.Data.Trivy.Source
	c.detachConfigMirrors()
}

func (c *Config) syncSecretRootsFromServer() {
	if c == nil {
		return
	}
	c.Security.EncryptionKey = c.Server.Security.EncryptionKey
	c.Security.EncryptionKeyVersion = c.Server.Security.EncryptionKeyVersion
	c.Security.EncryptionKeyRotatedAt = c.Server.Security.EncryptionKeyRotatedAt
	c.Agent.SigningKey = c.Server.Agents.SigningKey
	c.BackupPath.Encryption.Password = c.Server.Backup.Encryption.Password
	c.Page.Contact.CaptchaConfig.SecretKey = c.Server.Pages.Contact.CaptchaSecretKey
	c.SSL.LetsEncrypt.DNS.Credentials = cloneStringMap(c.Server.SSL.LetsEncrypt.DNSCredentials)
	c.Notify.Email.SMTP.Password = c.Server.Notifications.Email.SMTP.Password
	c.DB.Database.Password = c.Server.Database.Password
	c.DB.Database.Token = c.Server.Database.Token
	c.DB.Database.URL = c.Server.Database.URL
	c.DB.Cache.Password = c.Server.Cache.Password
	c.DB.Cache.URL = c.Server.Cache.URL
	c.Metrics.Prometheus.Token = c.Server.Metrics.Auth.Tokens.Prometheus
	c.Metrics.Grafana.Token = c.Server.Metrics.Auth.Tokens.Grafana
	c.Metrics.Loki.StatusToken = c.Server.Metrics.Auth.Tokens.Loki
	c.Auth = c.Server.Auth
}

func complianceForRuntime(value Compliance) Compliance {
	active := make(map[string]bool, len(value.Standards))
	for _, standard := range value.Standards {
		active[strings.ToLower(strings.TrimSpace(standard))] = true
	}
	value.GDPR = active["gdpr"]
	value.CCPA = active["ccpa"]
	value.HIPAA = active["hipaa"]
	value.SOC2 = active["soc2"]
	value.PCIDSS = active["pci_dss"]
	value.ISO27001 = active["iso27001"]
	value.FedRAMP = active["fedramp"]
	value.LGPD = active["lgpd"]
	value.PIPEDA = active["pipeda"]
	value.APPI = active["appi"]
	value.PDPA = active["pdpa_th"] || active["pdpa_sg"]
	return value
}

func complianceForConfig(value Compliance) Compliance {
	value.Standards = value.Standards[:0]
	for _, item := range []struct {
		name  string
		value bool
	}{{"gdpr", value.GDPR}, {"ccpa", value.CCPA}, {"hipaa", value.HIPAA}, {"soc2", value.SOC2}, {"pci_dss", value.PCIDSS}, {"iso27001", value.ISO27001}, {"fedramp", value.FedRAMP}, {"lgpd", value.LGPD}, {"pipeda", value.PIPEDA}, {"appi", value.APPI}} {
		if item.value {
			value.Standards = append(value.Standards, item.name)
		}
	}
	if value.PDPA {
		value.Standards = append(value.Standards, "pdpa_th")
	}
	return value
}

func (c *Config) syncOverlayToServer() {
	if c == nil {
		return
	}
	c.Server.Tor = c.Tor
	c.Server.I2P = c.I2P
}

func (c *Config) syncOverlayFromServer() {
	if c == nil {
		return
	}
	c.Tor = c.Server.Tor
	c.I2P = c.Server.I2P
}

func (c *Config) syncTerminalToServer() {
	if c == nil {
		return
	}
	c.Server.Output = c.Terminal
}

func (c *Config) syncTerminalFromServer() {
	if c == nil {
		return
	}
	c.Terminal = c.Server.Output
}

// Security holds security.* per PART 11 "Cryptographic Keys".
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
	EncryptionKeyVersion   int    `yaml:"encryption_key_version,omitempty"`
	EncryptionKeyRotatedAt string `yaml:"encryption_key_rotated_at,omitempty"`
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
	MFA            MFAPolicy       `yaml:"-"`
}

// MFAPolicy configures the second factors accepted for Server Admin access.
type MFAPolicy struct {
	AdminRequired bool     `yaml:"admin_required"`
	UserRequired  bool     `yaml:"user_required"`
	Methods       []string `yaml:"methods"`
	Enabled       bool     `yaml:"-"`
}

// SecurityIPBlock holds security.ip_block.* settings.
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
	RejectMessage string                    `yaml:"message,omitempty"`
	LogBlocked    bool                      `yaml:"log_blocked"`
	ExtraSources  []SecurityBlocklistSource `yaml:"sources"`
}

// SecurityBlocklistSource is one operator-added downloaded feed.
type SecurityBlocklistSource struct {
	ID      string `yaml:"id" json:"id"`
	Type    string `yaml:"type" json:"type"`
	URL     string `yaml:"url" json:"url"`
	Format  string `yaml:"format,omitempty" json:"format"`
	Enabled *bool  `yaml:"enabled,omitempty" json:"enabled"`
}

// PasswordPolicy holds security.password.* as specified in PART 11.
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
	MaxAgeDays int `yaml:"max_age"`
	// HistoryCount is how many previous passwords must be remembered.
	HistoryCount int `yaml:"history"`
}

// AccountLockout defines the shared rolling thresholds for user and admin
// account authentication failures.
type AccountLockout struct {
	Soft      AccountLockoutTier      `yaml:"soft"`
	Hard      AccountLockoutTier      `yaml:"hard"`
	Permanent PermanentAccountLockout `yaml:"permanent"`
}

// AccountLockoutTier holds one temporary account lock threshold.
type AccountLockoutTier struct {
	Attempts int      `yaml:"attempts"`
	Duration Duration `yaml:"duration"`
}

// PermanentAccountLockout holds the threshold for an admin-cleared lock.
type PermanentAccountLockout struct {
	Attempts int `yaml:"attempts"`
}

// SecurityReports controls retention for closed vulnerability reports.
type SecurityReports struct {
	Retention RetentionDuration `yaml:"retention"`
}

// SecurityTokens holds security.tokens.*.
type SecurityTokens struct {
	// DefaultExpiry sets the lifetime used when token creation omits expiry.
	// Zero means no expiry.
	DefaultExpiry Duration `yaml:"default_expiry"`
	// MaxExpiry is the longest lifetime an API token may be issued with.
	MaxExpiry Duration `yaml:"max_expiry"`
	// RotationReminder is the token age at which admins are reminded to rotate.
	RotationReminder Duration `yaml:"rotation_reminder"`
}

// Healthz holds healthz.* per PART 13.
type Healthz struct {
	// Root gates the optional root-level /healthz alias. The canonical
	// route stays /server/healthz whether or not the alias is mounted.
	RootAlias bool        `yaml:"root_alias"`
	Root      HealthzRoot `yaml:"-"`
}

// HealthzRoot is a runtime view of healthz.root_alias per AI.md PART 13 and PART 14.
type HealthzRoot struct {
	// Enabled mounts /healthz on the SAME handler as /server/healthz.
	// It is never a redirect, and it defaults to false.
	Enabled bool `yaml:"enabled"`
}

// Scheduler holds scheduler.* per AI.md PART 19. The scheduler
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
	Tasks map[string]SchedulerTask `yaml:",inline"`
}

// SchedulerTask holds one scheduler.{name}.* entry.
type SchedulerTask struct {
	// Description is the localized scheduler-page label for this task.
	Description string `yaml:"-"`
	// Schedule is a cron expression or an "@every"/"@hourly"-style
	// shorthand.
	Schedule string `yaml:"schedule"`
	// Enabled toggles the task. Non-skippable tasks ignore false.
	Enabled bool `yaml:"enabled"`
	// RetryOnFail reschedules a failed run after RetryDelay instead
	// of waiting for the next normal occurrence.
	RetryOnFail bool `yaml:"-"`
	// RetryDelay is how long to wait before a retried run.
	RetryDelay Duration `yaml:"-"`
	// Timeout bounds one complete task run, including its retries.
	Timeout Duration `yaml:"-"`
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
	UnknownBehavior string `yaml:"unknown"`
	// TorBehavior controls country rules for requests reliably identified as Tor.
	TorBehavior string `yaml:"tor"`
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

// Backup holds backup.* per AI.md PART 22.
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

// BackupEncryption holds backup.encryption.* per PART 22.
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

// BackupCompliance holds backup.compliance.* per PART 22.
type BackupCompliance struct {
	// Enabled refuses to create an unencrypted backup at all.
	Enabled bool `yaml:"enabled"`
}

// BackupRetention holds backup.retention.* per AI.md PART 22.
type BackupRetention struct {
	// MaxBackups is how many daily full backups to keep, 1-365.
	MaxBackups int `yaml:"daily"`
	// KeepWeekly is how many Sunday backups to keep, 0-52 (0 disables).
	KeepWeekly int `yaml:"weekly"`
	// KeepMonthly is how many 1st-of-month backups to keep, 0-12.
	KeepMonthly int `yaml:"monthly"`
	// KeepYearly is how many January 1st backups to keep, 0-10.
	KeepYearly int `yaml:"yearly"`
	// MaxTotalSize is a hard cap on total backup volume, as a percent
	// ("10%") or an absolute size ("50G"). Empty/zero disables it.
	// The cap overrides every count limit above.
	MaxTotalSize string `yaml:"max_size"`
}

// Update holds update.* per AI.md PART 23.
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
	DeferDays int `yaml:"defer"`
	// CLIMinVersion is the minimum supported CLI version advertised by autodiscover.
	CLIMinVersion string `yaml:"-"`
	// AgentMinVersion is the minimum supported agent version advertised by autodiscover.
	AgentMinVersion string           `yaml:"-"`
	MinVersion      UpdateMinVersion `yaml:"min_version"`
}

// UpdateMinVersion contains canonical minimum accepted client versions.
type UpdateMinVersion struct {
	CLI   string `yaml:"cli"`
	Agent string `yaml:"agent"`
}

// Contact holds contact.* per PART 12 "Contact Configuration".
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
	// Postmaster receives mail-system problems and is never public.
	Postmaster ContactRole `yaml:"postmaster"`
	General    ContactRole `yaml:"general"`
	DPO        ContactDPO  `yaml:"dpo"`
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

// Tor holds tor.* per PART 5 and PART 32.1. Tor detection is disabled while
// OnionAddress is empty.
type Tor struct {
	// Enabled controls whether the app-scoped hidden service starts.
	Enabled bool `yaml:"enabled"`
	// PublishAddress allows the active onion address on public surfaces.
	PublishAddress bool `yaml:"publish_address"`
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
	UseNetwork bool `yaml:"outbound"`
	// AllowUserPreference lets an individual request opt in or out of
	// Tor for outbound work, overriding UseNetwork.
	AllowUserPreference bool `yaml:"allow_user_outbound"`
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

// I2P holds i2p.* per AI.md PART 5 and PART 32.2. Its default is computed
// from application-container detection; an explicit false is preserved.
type I2P struct {
	// Enabled turns the eepsite on. Its default is true in application
	// containers and false on hosts and in VMs.
	Enabled bool `yaml:"enabled"`
	// PublishAddress allows the active eepsite address on public surfaces.
	PublishAddress bool `yaml:"publish_address"`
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

// Load reads server.yml from the resolved config path, filling every
// unset field with its default, and validating the result. Invalid values are
// replaced with defaults and recorded in Warnings rather than
// aborting startup. An unparseable file is ignored and its parse error
// is recorded; the file is written back when validation changes a parseable document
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
// repairing permissions, or persisting any configuration files.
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
	baseline, err := cloneConfigSnapshot(cfg)
	if err != nil {
		return nil, fmt.Errorf("config: snapshot default configuration: %w", err)
	}
	cfg.snapshot = baseline
	cfg.portFallback = portFallback
	cfg.path = p.ConfigFile
	cfg.readOnlyLoad = readOnly
	cfg.secretsPath = filepath.Join(filepath.Dir(p.ConfigFile), "secrets.yml")
	cfg.sources = make(map[string]string)

	if !readOnly {
		if err := os.MkdirAll(filepath.Dir(p.ConfigFile), 0o750); err != nil {
			return nil, fmt.Errorf("config: create config dir: %w", err)
		}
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
		existed = true
		cfg.firstRun = false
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
		if !parseFailed {
			validateConfigLayer(cfg, lowerLayer, p.ConfigFile, data, startupConfigShadows(startupSettings))
		}
	case os.IsNotExist(err):
		// First run: the defaults stand as loaded.
	default:
		return nil, fmt.Errorf("config: read %s: %w", p.ConfigFile, err)
	}

	loadAreaDropIns(cfg, filepath.Dir(p.ConfigFile), startupConfigShadows(startupSettings))
	configHasSecrets := hasPersistableSecrets(cfg)
	loadSecrets(cfg, readOnly)
	cfg.syncDatabaseFromCanonical()
	if readOnly && !existed {
		cfg.applyDatabaseInitEnv(defaults)
		cfg.applyCacheInitEnv()
	}
	expandDatabaseEnvironmentReferences(cfg)
	cfg.syncCanonicalFromDatabase()
	decryptBackupPassword(cfg)
	cfg.syncSecretRootsFromServer()
	if !readOnly {
		cfg.applyInitEnv(!existed)
	}
	cfg.applyClusterEnv()
	cfg.applyOutputEnv()
	if startupSettings != nil {
		startupSettings.Apply(cfg)
	}
	cfg.syncCanonicalFromDatabase()
	cfg.snapshot, err = cloneConfigSnapshot(cfg)
	if err != nil {
		return nil, fmt.Errorf("config: snapshot loaded configuration layer: %w", err)
	}
	secretURLNormalized := normalizeLibSQLURL(cfg)
	configHasSecrets = configHasSecrets || secretURLNormalized
	dnsNeedsEncryption := decryptDNSCredentials(cfg)
	backupNeedsEncryption := backupPasswordNeedsEncryption(cfg)
	samlNeedsEncryption := decryptSAMLPrivateKeys(cfg)
	agentNeedsEncryption := decryptAgentSigningKey(cfg)
	configHasSecrets = configHasSecrets || secretURLNormalized || dnsNeedsEncryption || backupNeedsEncryption || samlNeedsEncryption || agentNeedsEncryption
	cfg.syncSecretRootsFromServer()
	cfg.Validate()
	cfg.syncCanonicalFromDatabase()
	dnsNeedsKey := dnsNeedsEncryption && strings.TrimSpace(cfg.Server.Security.EncryptionKey) == ""
	backupNeedsKey := backupNeedsEncryption && strings.TrimSpace(cfg.Server.Security.EncryptionKey) == ""
	samlNeedsKey := samlNeedsEncryption && strings.TrimSpace(cfg.Server.Security.EncryptionKey) == ""
	cfg.dnsSecretWriteDeferred = dnsNeedsKey
	cfg.backupSecretWriteDeferred = backupNeedsKey
	cfg.samlSecretWriteDeferred = samlNeedsKey
	cfg.snapshot, err = cloneConfigSnapshot(cfg)
	if err != nil {
		return nil, fmt.Errorf("config: snapshot loaded configuration: %w", err)
	}
	if cfg.databaseURLListNormalized && cfg.snapshot != nil {
		cfg.snapshot.Server.Database = cfg.databaseURLListOriginal
		cfg.snapshot.DB.Database = cfg.databaseURLListOriginal
		cfg.snapshot.DB.Cluster = cfg.databaseClusterOriginal
	}
	saveRequired := !readOnly && !parseFailed && !cfg.databaseURLListRejected && (!existed || configHasSecrets || cfg.databaseURLListNormalized)
	if saveRequired && (!configHasSecrets || !cfg.secretsWriteBlocked) && !dnsNeedsKey && !backupNeedsKey && !samlNeedsKey {
		if err := cfg.Save(); err != nil {
			return nil, fmt.Errorf("config: save %s: %w", p.ConfigFile, err)
		}
	}
	if !readOnly && !cfg.databaseURLListRejected && configHasSecrets && !cfg.secretsWriteBlocked && !dnsNeedsKey && !backupNeedsKey && !samlNeedsKey {
		for _, path := range append([]string{cfg.path}, cfg.dropInPaths...) {
			if _, err := moveInlineSecretsFromFile(path); err != nil {
				return nil, fmt.Errorf("config: move credentials from %s: %w", path, err)
			}
		}
	}
	return cfg, nil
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
		return fmt.Errorf("config: invalid mode %q: must be production, development, or debug", value)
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
	if c.snapshot == nil {
		c.syncConfigRootsToServer()
	} else {
		c.syncConfigRootsFromServer()
	}
	c.syncCanonicalFromDatabase()
	c.syncOverlayFromServer()
	c.syncTerminalFromServer()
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
	if c.databaseURLListNormalized || !databaseStringHasCredential(c.Server.Database.URL) {
		remove = append(remove, []string{"db", "url"})
	}
	if !urlHasCredential(c.Server.Cache.URL) {
		remove = append(remove, []string{"db", "cache", "url"})
	}
	if _, err := os.Stat(c.secretsPath); os.IsNotExist(err) {
		remove = nil
	}
	if len(secrets) > 0 || (len(remove) > 0 && !c.secretsWriteBlocked) {
		if c.secretsWriteBlocked {
			return fmt.Errorf("config: cannot save secrets while %s is unparseable", c.secretsPath)
		}
		if err := saveSecretValues(c.secretsPath, secrets, remove...); err != nil {
			return err
		}
	}
	if err := c.saveConfigChanges(); err != nil {
		return err
	}
	for _, path := range append([]string{c.path}, c.dropInPaths...) {
		if _, err := moveInlineSecretsFromFile(path); err != nil {
			return fmt.Errorf("config: move credentials from %s: %w", path, err)
		}
	}
	c.dnsSecretWriteDeferred = false
	c.backupSecretWriteDeferred = false
	c.samlSecretWriteDeferred = false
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
