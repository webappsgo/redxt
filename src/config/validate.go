package config

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand"
	"mime"
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/paths"
	tftpservice "github.com/webappsgo/redxt/src/tftp"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

// Valid enumerations for the settings that accept a fixed set of
// values. A value outside its set is replaced with the default and a
// warning is recorded.
var (
	validLogLevels       = LogLevels
	validAccessFormats   = []string{"apache", "apache_common", "nginx", "json", "custom"}
	validTextFormats     = []string{"text", "json"}
	validSecurityFormats = []string{"fail2ban", "syslog", "cef", "json", "text"}
	validRotate          = []string{"never", "daily", "weekly", "monthly", "yearly"}
	validCacheTypes      = CacheTypes
	validDatabaseTypes   = DatabaseDrivers
	validSameSite        = []string{"strict", "lax", "none"}
	validSecure          = []string{"auto", "true", "false"}
	validTLSVersions     = []string{"TLS1.2", "TLS1.3"}
	validACMEChallenges  = []string{"http-01", "tls-alpn-01", "dns-01"}
	validAccountModes    = AccountModes
	validVisibilities    = ProfileVisibilities
	validBlocklistID     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	validMetaName        = regexp.MustCompile(`^[a-z0-9:_.-]+$`)
	validAccentColor     = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	validOrgRoles        = OrgRoles
	reservedAdminPaths   = map[string]struct{}{
		"about": {}, "api": {}, "assets": {}, "auth": {}, "contact": {},
		"docs": {}, "health": {}, "healthz": {}, "help": {}, "metrics": {},
		"preferences": {}, "privacy": {}, "security": {}, "static": {},
		"terms": {}, "version": {},
	}
)

// MinPasswordLength is the shortest password AI.md PART 34 permits a
// deployment to configure.
const MinPasswordLength = 8

// Validate checks every configuration value, replacing anything
// invalid with its documented default and recording a warning.
//
// This implements the governing rule of AI.md PART 12: an invalid
// setting warns and falls back to the default; it never fails
// startup. Validate returns true when it changed anything, which
// tells Load to persist the corrected document.
func (c *Config) Validate() bool {
	before := len(c.warnings)
	def := DefaultConfig()
	c.prepareLimitSettings(def)

	c.validateDirectories()
	c.validateServer(def)
	c.validateExternalAuth()
	c.validateDNS(def)
	c.validateDHCP("dhcpv4", &c.DHCPv4, def.DHCPv4)
	c.validateDHCP("dhcpv6", &c.DHCPv6, def.DHCPv6)
	c.validateTFTP(def)
	c.validateLimits(def)
	c.validateCompression(def)
	c.validateSession(def)
	c.validateRateLimit(def)
	c.validateI18n(def)
	c.validateCache(def)
	c.validateLogs(def)
	c.validateDatabase(def)
	c.validateTrustedProxies()
	c.validateSSL(def)
	c.validateWeb(def)
	c.validateCSRF(def)
	c.validateUsers(def)
	c.validateOrgs(def)
	c.validateCustomDomains(def)
	c.validateDDNSProvider(def)
	c.validateNotifications(def)
	c.validateScheduler(def)
	c.validateGeoIP(def)
	c.validateMetrics(def)
	c.validateRemoteMetrics()
	c.validateBackup(def)
	c.validateRestore(def)
	c.validateUpdate(def)
	c.validateMaintenance(def)
	c.validateTor(def)
	c.validateI2P(def)
	c.validateTracking(def)
	c.validatePages(def)
	c.validateBranding(def)

	return len(c.warnings) != before
}

func (c *Config) validateDHCP(name string, listener *DHCP, def DHCP) {
	address := unbracketAddress(strings.TrimSpace(listener.Address))
	ip := net.ParseIP(address)
	wrongFamily := ip != nil && (name == "dhcpv4" && ip.To4() == nil || name == "dhcpv6" && ip.To4() != nil)
	if address != "" && (ip == nil && address != "localhost" || wrongFamily) {
		c.warnf("invalid %s.address %q, using the server listen address", name, listener.Address)
		listener.Address = def.Address
	} else {
		listener.Address = address
	}
	advertise := unbracketAddress(strings.TrimSpace(listener.AdvertiseAddress))
	advertiseIP := net.ParseIP(advertise)
	wrongAdvertiseFamily := advertiseIP != nil &&
		(name == "dhcpv4" && advertiseIP.To4() == nil || name == "dhcpv6" && advertiseIP.To4() != nil)
	if advertise != "" && (advertiseIP == nil || wrongAdvertiseFamily ||
		advertiseIP.IsUnspecified() || advertiseIP.IsMulticast() || advertiseIP.IsLoopback()) {
		c.warnf("invalid %s.advertise_address %q, using no advertised address", name, listener.AdvertiseAddress)
		listener.AdvertiseAddress = def.AdvertiseAddress
	} else {
		listener.AdvertiseAddress = advertise
	}
	if listener.Port < 1 || listener.Port > 65535 {
		if listener.Port != 0 {
			c.warnf("invalid %s.port %d, using %d", name, listener.Port, def.Port)
		}
		listener.Port = def.Port
	}
	if name == "dhcpv6" && listener.ServerDUID != "" {
		duid, err := hex.DecodeString(listener.ServerDUID)
		if err != nil || len(duid) < 3 || len(duid) > 128 {
			c.warnf("invalid dhcpv6.server_duid, using a node-derived DUID")
			listener.ServerDUID = ""
		} else {
			listener.ServerDUID = hex.EncodeToString(duid)
		}
	}
}

func (c *Config) validateExternalAuth() {
	for _, family := range []struct {
		name   string
		config *AuthProviderFamily
	}{
		{name: "oidc", config: &c.Server.Auth.OIDC},
		{name: "ldap", config: &c.Server.Auth.LDAP},
		{name: "saml", config: &c.Server.Auth.SAML},
	} {
		for i, provider := range family.config.Providers {
			if provider == nil {
				continue
			}
			value, exists := provider["enabled"]
			if !exists {
				provider["enabled"] = true
				continue
			}
			if _, ok := value.(bool); !ok {
				name, _ := provider["name"].(string)
				c.warnf("invalid server.auth.%s.providers[%d].enabled for %q, using true", family.name, i, name)
				provider["enabled"] = true
			}
		}
	}
}

func (c *Config) validateDirectories() {
	for _, setting := range []struct {
		name  string
		value *string
	}{
		{name: "data.dir", value: &c.Data.Dir},
		{name: "cache.dir", value: &c.CachePath.Dir},
		{name: "log.dir", value: &c.Logs.Dir},
		{name: "backup.dir", value: &c.BackupPath.Dir},
	} {
		if *setting.value == "" {
			continue
		}
		clean, err := paths.SafeDirPath(*setting.value)
		if err != nil {
			c.warnf("invalid %s %q, using the platform default", setting.name, *setting.value)
			*setting.value = ""
			continue
		}
		*setting.value = filepath.Clean(clean)
	}
}

func (c *Config) validateTracking(def *Config) {
	tracking := &c.Server.Tracking
	tracking.Type = strings.ToLower(strings.TrimSpace(tracking.Type))
	tracking.ID = strings.TrimSpace(tracking.ID)
	tracking.URL = strings.TrimSpace(tracking.URL)
	if tracking.Type == "" || tracking.Type == "none" {
		tracking.Type = ""
		return
	}
	valid := false
	switch tracking.Type {
	case "google":
		valid = regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`).MatchString(tracking.ID)
	case "matomo", "piwik":
		_, err := strconv.Atoi(tracking.ID)
		valid = err == nil && validTrackingURL(tracking.URL, true)
	case "owa", "umami":
		valid = tracking.ID != "" && validTrackingURL(tracking.URL, true)
		if tracking.Type == "umami" {
			_, err := uuid.Parse(tracking.ID)
			valid = err == nil && validTrackingURL(tracking.URL, true)
		}
	case "fathom":
		valid = tracking.ID != "" && validTrackingURL(tracking.URL, false)
	case "plausible":
		valid = validTrackingDomain(tracking.ID) && validTrackingURL(tracking.URL, false)
	case "simple":
		valid = validTrackingURL(tracking.URL, false)
	case "cloudflare":
		valid = tracking.ID != "" && validTrackingURL(tracking.URL, false)
	}
	if !valid {
		c.warnf("invalid server.tracking configuration for type %q, disabling tracking", tracking.Type)
		*tracking = def.Server.Tracking
	}
}

// ValidateTracking normalizes and validates one analytics provider setting
// without running unrelated server configuration validators.
func ValidateTracking(value Tracking) (Tracking, error) {
	probe := DefaultConfig()
	before := len(probe.warnings)
	probe.Server.Tracking = value
	probe.validateTracking(DefaultConfig())
	if len(probe.warnings) > before {
		return Tracking{}, fmt.Errorf("%s", probe.warnings[before])
	}
	return probe.Server.Tracking, nil
}

func validTrackingURL(value string, required bool) bool {
	if value == "" {
		return !required
	}
	parsed, err := url.ParseRequestURI(value)
	return err == nil && parsed.IsAbs() && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil
}

func validTrackingDomain(value string) bool {
	if value == "" || len(value) > 253 || net.ParseIP(value) != nil {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(value, "."), ".") {
		if len(label) == 0 || len(label) > 63 || !regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$`).MatchString(label) {
			return false
		}
	}
	return true
}

func (c *Config) validateBranding(def *Config) {
	b := &c.Server.Branding
	if c.sources["server.branding.title"] == "" && b.Title == def.Server.Branding.Title && c.Server.ApplicationName != DefaultApplicationName {
		b.Title = c.Server.ApplicationName
	}
	if c.sources["server.branding.tagline"] == "" && b.Tagline.Text == "" && !b.Tagline.IsMap && c.Server.ApplicationTagline != DefaultApplicationTagline {
		b.Tagline.Text = c.Server.ApplicationTagline
	}
	b.Title = strings.TrimSpace(b.Title)
	if b.Title == "" || len(b.Title) > 120 {
		c.warnf("invalid server.branding.title, using the built-in title")
		b.Title = def.Server.Branding.Title
	}
	for name, value := range map[string]*LocalizedText{"tagline": &b.Tagline, "description": &b.Description} {
		if value.Invalid || len(value.Text) > 4096 {
			c.warnf("invalid server.branding.%s, using the built-in value", name)
			*value = LocalizedText{}
			continue
		}
		for language, text := range value.Translations {
			if len(text) > 4096 || (language != "default" && !i18n.IsSupported(language)) {
				c.warnf("invalid server.branding.%s language %q, ignoring it", name, language)
				delete(value.Translations, language)
			}
		}
		if value.IsMap && len(value.Translations) == 0 {
			*value = LocalizedText{}
		}
	}
	for key, value := range map[string]string{"favicon": b.Favicon, "logo": b.Logo, "seo.og_image": c.Server.SEO.OGImage} {
		if !validBrandingImageValue(value) {
			c.warnf("invalid server.%s, using the embedded default", key)
			switch key {
			case "favicon":
				b.Favicon = ""
			case "logo":
				b.Logo = ""
			case "seo.og_image":
				c.Server.SEO.OGImage = ""
			}
		}
	}
	s := &c.Server.SEO
	if len(s.TitleSeparator) > 8 {
		c.warnf("invalid server.seo.title_separator, using %q", def.Server.SEO.TitleSeparator)
		s.TitleSeparator = def.Server.SEO.TitleSeparator
	}
	if s.OpenGraph.Type == "" {
		s.OpenGraph.Type = def.Server.SEO.OpenGraph.Type
	}
	if s.OpenGraph.Type != "website" && s.OpenGraph.Type != "article" {
		c.warnf("invalid server.seo.opengraph.type, using %q", def.Server.SEO.OpenGraph.Type)
		s.OpenGraph.Type = def.Server.SEO.OpenGraph.Type
	}
	if s.Twitter.Card != "summary" && s.Twitter.Card != "summary_large_image" {
		c.warnf("invalid server.seo.twitter.card, using %q", def.Server.SEO.Twitter.Card)
		s.Twitter.Card = def.Server.SEO.Twitter.Card
	}
	if len(s.MetaTags) > 20 {
		c.warnf("server.seo.meta_tags has more than 20 entries; keeping the first 20")
		trimmed := make(map[string]string, 20)
		for name, value := range s.MetaTags {
			if len(trimmed) == 20 {
				break
			}
			trimmed[name] = value
		}
		s.MetaTags = trimmed
	}
	for name, value := range s.MetaTags {
		if !validMetaName.MatchString(name) || len(value) > 4096 || isGeneratedMetaName(name) {
			c.warnf("invalid server.seo.meta_tags entry %q, ignoring it", name)
			delete(s.MetaTags, name)
		}
	}
	if s.Canonical != "" && !validHTTPSOrigin(s.Canonical) {
		c.warnf("invalid server.seo.canonical, using the request origin")
		s.Canonical = ""
	}
	for name, entry := range c.Server.Branding.Content {
		validName := name == "header" || name == "about" || name == "privacy" || name == "footer" || name == "terms"
		format := entry.Format
		if format == "" {
			if name == "header" || name == "footer" {
				format = "html"
			} else {
				format = "md"
			}
		}
		validFormat := format == "md" || format == "html" || format == "txt"
		if name == "header" || name == "footer" {
			validFormat = format == "html"
		}
		tooLarge := len(entry.Body.Text) > 256*1024
		for _, body := range entry.Body.Translations {
			tooLarge = tooLarge || len(body) > 256*1024
		}
		if !validName || !validFormat || tooLarge || !entry.Body.Present || entry.Body.Invalid {
			c.warnf("invalid server.branding.content.%s, ignoring entry", name)
			delete(c.Server.Branding.Content, name)
			continue
		}
		entry.Format = format
		c.Server.Branding.Content[name] = entry
	}
}

func validBrandingImageValue(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return true
	}
	if strings.HasPrefix(strings.ToLower(value), "https://") {
		u, err := url.Parse(value)
		return err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != "" && u.User == nil
	}
	if strings.HasPrefix(value, "data:") {
		return validBrandingDataURI(value)
	}
	extension := strings.ToLower(path.Ext(value))
	return path.Base(value) == value && value != "." && value != ".." && !strings.ContainsAny(value, `/\\`) &&
		(extension == ".svg" || extension == ".png" || extension == ".ico" || extension == ".webp" || extension == ".jpg")
}

// IsValidBrandingImageValue reports whether a branding image URL, data URI,
// or asset file name meets the configured image format and size contract.
func IsValidBrandingImageValue(value string) bool {
	return validBrandingImageValue(value)
}

func validBrandingDataURI(value string) bool {
	meta, encoded, ok := strings.Cut(strings.TrimPrefix(value, "data:"), ",")
	if !ok {
		return false
	}
	base64Encoded := strings.HasSuffix(strings.ToLower(meta), ";base64")
	if base64Encoded {
		meta = meta[:len(meta)-len(";base64")]
	}
	mediaType, params, err := mime.ParseMediaType(meta)
	if err != nil || !allowedBrandingImageType(mediaType) || len(params) != 0 {
		return false
	}
	var data []byte
	if base64Encoded {
		if base64.StdEncoding.DecodedLen(len(encoded)) > 256*1024+2 {
			return false
		}
		data, err = base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return false
		}
	} else {
		if len(encoded) > 3*(256*1024) {
			return false
		}
		decoded, decodeErr := url.PathUnescape(encoded)
		if decodeErr != nil {
			return false
		}
		data = []byte(decoded)
	}
	return len(data) > 0 && len(data) <= 256*1024 && brandingImagePayloadMatches(mediaType, data)
}

func allowedBrandingImageType(mediaType string) bool {
	switch strings.ToLower(mediaType) {
	case "image/png", "image/jpeg", "image/webp", "image/x-icon", "image/svg+xml":
		return true
	default:
		return false
	}
}

func brandingImagePayloadMatches(mediaType string, data []byte) bool {
	switch strings.ToLower(mediaType) {
	case "image/png":
		return len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n"
	case "image/jpeg":
		return len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff
	case "image/webp":
		return len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
	case "image/x-icon":
		return len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0
	case "image/svg+xml":
		text := strings.ToLower(string(data))
		return strings.Contains(text, "<svg") && !strings.Contains(text, "<script") && !strings.Contains(text, "javascript:") && !strings.Contains(text, "onload=")
	default:
		return false
	}
}

func validHTTPSOrigin(value string) bool {
	u, err := url.Parse(strings.TrimSpace(value))
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

// ValidPublicOrigin reports whether value is an allowed absolute public origin.
func ValidPublicOrigin(value string) bool {
	return validPublicOrigin(value, publicOriginInterfaceIPs())
}

func validPublicOrigin(value string, ownIPs []net.IP) bool {
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !validPublicOriginHost(host) {
		return false
	}
	if port := u.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return false
		}
	}

	ip := net.ParseIP(host)
	local := strings.EqualFold(host, "localhost") || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit")
	if ip != nil {
		local = ip.IsLoopback() || ip.IsPrivate()
		if !local && !containsIP(ownIPs, ip) {
			return false
		}
	} else if !local {
		if !validPublicOriginDNSName(host) {
			return false
		}
	}
	return scheme == "https" || local
}

func publicOriginInterfaceIPs() []net.IP {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	ips := make([]net.IP, 0, len(addresses))
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address.String())
		if err == nil && ip != nil {
			ips = append(ips, ip)
		}
		if parsed, ok := address.(*net.IPAddr); ok && parsed.IP != nil {
			ips = append(ips, parsed.IP)
		}
	}
	return ips
}

func containsIP(addresses []net.IP, target net.IP) bool {
	for _, address := range addresses {
		if address.Equal(target) {
			return true
		}
	}
	return false
}

func validPublicOriginHost(host string) bool {
	if host == "" || strings.ContainsAny(host, " /\\\t\r\n") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit") {
		return validPublicOriginDNSName(host)
	}
	return validPublicOriginDNSName(host)
}

func validPublicOriginDNSName(host string) bool {
	if host == "localhost" {
		return true
	}
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	if strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p") || strings.HasSuffix(host, ".exit") {
		return true
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

func isGeneratedMetaName(name string) bool {
	switch name {
	case "description", "keywords", "author", "robots", "viewport":
		return true
	default:
		return false
	}
}

func (c *Config) validateMaintenance(def *Config) {
	m := &c.Server.Maintenance
	if m.SelfHealing.RetryInterval <= 0 {
		c.warnf("invalid maintenance.self_healing.retry_interval %v, using %v", m.SelfHealing.RetryInterval, def.Server.Maintenance.SelfHealing.RetryInterval)
		m.SelfHealing.RetryInterval = def.Server.Maintenance.SelfHealing.RetryInterval
	}
	if m.SelfHealing.MaxAttempts < 0 {
		c.warnf("invalid maintenance.self_healing.max_attempts %d, using %d", m.SelfHealing.MaxAttempts, def.Server.Maintenance.SelfHealing.MaxAttempts)
		m.SelfHealing.MaxAttempts = def.Server.Maintenance.SelfHealing.MaxAttempts
	}
	if m.Cleanup.DiskThreshold < 1 || m.Cleanup.DiskThreshold > 100 {
		c.warnf("invalid maintenance.cleanup.disk_threshold %d, using %d", m.Cleanup.DiskThreshold, def.Server.Maintenance.Cleanup.DiskThreshold)
		m.Cleanup.DiskThreshold = def.Server.Maintenance.Cleanup.DiskThreshold
	}
	if m.Cleanup.LogRetentionDays < 0 {
		c.warnf("invalid maintenance.cleanup.log_retention_days %d, using %d", m.Cleanup.LogRetentionDays, def.Server.Maintenance.Cleanup.LogRetentionDays)
		m.Cleanup.LogRetentionDays = def.Server.Maintenance.Cleanup.LogRetentionDays
	}
}

func (c *Config) validatePages(def *Config) {
	if strings.TrimSpace(c.Server.Pages.Help.MCP) == "" {
		c.warnf("server.pages.help.mcp is empty, using the built-in redxt MCP guide")
		c.Server.Pages.Help.MCP = def.Server.Pages.Help.MCP
	}
	contact := &c.Server.Pages.Contact
	if strings.TrimSpace(contact.SuccessMessage) == "" {
		contact.SuccessMessage = def.Server.Pages.Contact.SuccessMessage
	}
	if contact.Antispam.MinFillSeconds < 0 || contact.Antispam.MaxAgeSeconds < 0 || contact.Antispam.PerIP < 0 || contact.Antispam.PerEmail < 0 || contact.Antispam.Global < 0 || contact.Antispam.MaxLinks < 0 || contact.Antispam.Strikes < 0 || contact.Antispam.BanHours < 0 || contact.Antispam.ReviewMinSeconds < 0 || contact.Antispam.ReviewMaxSeconds < 0 || contact.Antispam.DuplicateWindowHours < 0 || contact.Antispam.Window < 0 {
		c.warnf("invalid server.pages.contact.antispam value, restoring the documented defaults")
		contact.Antispam = def.Server.Pages.Contact.Antispam
	}
	if contact.Antispam.MaxAgeSeconds > 0 && contact.Antispam.MinFillSeconds > contact.Antispam.MaxAgeSeconds {
		c.warnf("server.pages.contact.antispam.min_fill_seconds exceeds max_age_seconds, using the documented defaults")
		contact.Antispam.MinFillSeconds = def.Server.Pages.Contact.Antispam.MinFillSeconds
	}
	if contact.Antispam.ReviewMaxSeconds > 0 && contact.Antispam.ReviewMinSeconds > contact.Antispam.ReviewMaxSeconds {
		c.warnf("server.pages.contact.antispam.review_min_seconds exceeds review_max_seconds, using the documented defaults")
		contact.Antispam.ReviewMinSeconds = def.Server.Pages.Contact.Antispam.ReviewMinSeconds
	}
	if contact.Antispam.BlockedWords == nil {
		contact.Antispam.BlockedWords = []string{}
	}
	if contact.Antispam.BlockedEmailDomains == nil {
		contact.Antispam.BlockedEmailDomains = []string{}
	}
	switch contact.Captcha {
	case "simple":
	case "recaptcha", "hcaptcha":
		var missing []string
		if strings.TrimSpace(contact.CaptchaSiteKey) == "" {
			missing = append(missing, "captcha_site_key")
		}
		if strings.TrimSpace(contact.CaptchaSecretKey) == "" {
			missing = append(missing, "captcha_secret_key")
		}
		if len(missing) > 0 {
			c.warnf("server.pages.contact.%s missing for %s, using simple captcha", strings.Join(missing, " and server.pages.contact."), contact.Captcha)
			contact.Captcha = def.Server.Pages.Contact.Captcha
		}
	default:
		c.warnf("invalid server.pages.contact.captcha %q, using %s", contact.Captcha, def.Server.Pages.Contact.Captcha)
		contact.Captcha = def.Server.Pages.Contact.Captcha
	}
}

// validateDNS checks the core DNS listener address and port. The empty address
// deliberately inherits server.listen at runtime.
func (c *Config) validateDNS(def *Config) {
	d := &c.DNS
	if d.QueryLogRetentionDays < 1 || d.QueryLogRetentionDays > 3650 {
		c.warnf("invalid dns.query_log_retention_days %d, using %d", d.QueryLogRetentionDays, def.DNS.QueryLogRetentionDays)
		d.QueryLogRetentionDays = def.DNS.QueryLogRetentionDays
	}
	if forwarders, err := validateDNSForwarderPair(d.Forwarders, def.DNS.Forwarders); err != nil {
		c.warnf("invalid dns.forwarders pair (%v), using built-in defaults", err)
		d.Forwarders = forwarders
	}
	if err := ValidateDNSRecursionCIDRs(d.Recursion.AllowedCIDRs); err != nil {
		c.warnf("invalid dns.recursion.allowed_cidrs, using built-in private-network defaults")
		d.Recursion.AllowedCIDRs = append([]string(nil), def.DNS.Recursion.AllowedCIDRs...)
	}
	if anchors, err := ValidateDNSNegativeTrustAnchors(d.Recursion.NegativeTrustAnchors, time.Now().UTC()); err != nil {
		c.warnf("invalid dns.recursion.negative_trust_anchors, disabling configured DNSSEC exceptions")
		d.Recursion.NegativeTrustAnchors = append([]DNSNegativeTrustAnchor(nil), def.DNS.Recursion.NegativeTrustAnchors...)
	} else {
		d.Recursion.NegativeTrustAnchors = anchors
	}
	if d.Recursion.AllowAny {
		c.warnf("dns.recursion.allow_any is enabled; recursive DNS is available to public clients")
	}
	address := unbracketAddress(strings.TrimSpace(d.Address))
	if address != "" && net.ParseIP(address) == nil && address != "localhost" {
		c.warnf("invalid dns.address %q, using the server listen address", d.Address)
		d.Address = def.DNS.Address
	} else {
		d.Address = address
	}
	if d.Port < 1 || d.Port > 65535 {
		if d.Port != 0 {
			c.warnf("invalid dns.port %d, using %d", d.Port, def.DNS.Port)
		}
		d.Port = def.DNS.Port
	}
	dot := &d.DoT
	address = unbracketAddress(strings.TrimSpace(dot.Address))
	if address != "" && net.ParseIP(address) == nil && address != "localhost" {
		c.warnf("invalid dns.dot.address %q, using the DNS listener address", dot.Address)
		dot.Address = def.DNS.DoT.Address
	} else {
		dot.Address = address
	}
	if dot.Port < 1 || dot.Port > 65535 {
		if dot.Port != 0 {
			c.warnf("invalid dns.dot.port %d, using %d", dot.Port, def.DNS.DoT.Port)
		}
		dot.Port = def.DNS.DoT.Port
	}
	doq := &d.DoQ
	address = unbracketAddress(strings.TrimSpace(doq.Address))
	if address != "" && net.ParseIP(address) == nil && address != "localhost" {
		c.warnf("invalid dns.doq.address %q, using the DNS listener address", doq.Address)
		doq.Address = def.DNS.DoQ.Address
	} else {
		doq.Address = address
	}
	if doq.Port < 1 || doq.Port > 65535 {
		if doq.Port != 0 {
			c.warnf("invalid dns.doq.port %d, using %d", doq.Port, def.DNS.DoQ.Port)
		}
		doq.Port = def.DNS.DoQ.Port
	}
}

// ValidateDNSRecursionCIDRs accepts canonical network prefixes only. The
// operator-controlled allow_any setting is kept separate from this list.
func ValidateDNSRecursionCIDRs(values []string) error {
	seen := make(map[netip.Prefix]struct{}, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return fmt.Errorf("invalid DNS recursion CIDR")
		}
		if _, exists := seen[prefix]; exists {
			return fmt.Errorf("duplicate DNS recursion CIDR")
		}
		seen[prefix] = struct{}{}
	}
	return nil
}

func (c *Config) validateTFTP(def *Config) {
	t := &c.TFTP
	address := unbracketAddress(strings.TrimSpace(t.Address))
	if address != "" && net.ParseIP(address) == nil && address != "localhost" {
		c.warnf("invalid tftp.address %q, using the server listen address", t.Address)
		t.Address = def.TFTP.Address
	} else {
		t.Address = address
	}
	if t.Port < 1 || t.Port > 65535 {
		if t.Port != 0 {
			c.warnf("invalid tftp.port %d, using %d", t.Port, def.TFTP.Port)
		}
		t.Port = def.TFTP.Port
	}
	if _, err := tftpservice.ParseSourcePolicy(t.AccessCIDRs); err != nil {
		c.warnf("invalid tftp.access_cidrs, using the private-range default")
		t.AccessCIDRs = append([]string(nil), def.TFTP.AccessCIDRs...)
	}
}

// validateScheduler checks server.scheduler.* per AI.md PART 19. The
// scheduler itself has no on/off switch, so this only normalizes the
// timezone, catch-up window, and task schedules.
func (c *Config) validateScheduler(def *Config) {
	s := &c.Server.Scheduler

	if s.Timezone == "" {
		s.Timezone = def.Server.Scheduler.Timezone
	} else if _, err := time.LoadLocation(s.Timezone); err != nil {
		c.warnf("invalid scheduler.timezone %q, using %q", s.Timezone, def.Server.Scheduler.Timezone)
		s.Timezone = def.Server.Scheduler.Timezone
	}

	if s.CatchUpWindow < 0 {
		c.warnf("invalid scheduler.catch_up_window %v, using %v", s.CatchUpWindow, def.Server.Scheduler.CatchUpWindow)
		s.CatchUpWindow = def.Server.Scheduler.CatchUpWindow
	}

	if s.Tasks == nil {
		s.Tasks = defaultSchedulerTasks()
		return
	}
	defaults := defaultSchedulerTasks()
	for name, defTask := range defaults {
		task, ok := s.Tasks[name]
		if !ok {
			s.Tasks[name] = defTask
			continue
		}
		if task.Schedule == "" {
			task.Schedule = defTask.Schedule
		}
		if task.Timeout <= 0 {
			if task.Timeout < 0 {
				c.warnf("invalid server.scheduler.tasks.%s.timeout %v, using %v", name, task.Timeout, defTask.Timeout)
			}
			task.Timeout = defTask.Timeout
		}
		s.Tasks[name] = task
	}
}

// validateBackupRetention checks the numeric retention limits from
// AI.md PART 22. Every threshold here is a warn-not-error ceiling:
// an operator may exceed it deliberately, but redxt flags the choice.
func (c *Config) validateBackupRetention(r *BackupRetention, def BackupRetention) {
	if r.MaxBackups <= 0 {
		c.warnf("server.backup.retention.max_backups %d invalid, using default %d", r.MaxBackups, def.MaxBackups)
		r.MaxBackups = def.MaxBackups
	} else if r.MaxBackups > 7 {
		c.warnf("server.backup.retention.max_backups %d exceeds recommended 7", r.MaxBackups)
	}
	if r.KeepWeekly < 0 {
		c.warnf("server.backup.retention.keep_weekly %d invalid, using default %d", r.KeepWeekly, def.KeepWeekly)
		r.KeepWeekly = def.KeepWeekly
	} else if r.KeepWeekly > 8 {
		c.warnf("server.backup.retention.keep_weekly %d exceeds recommended 8", r.KeepWeekly)
	}
	if r.KeepMonthly < 0 {
		c.warnf("server.backup.retention.keep_monthly %d invalid, using default %d", r.KeepMonthly, def.KeepMonthly)
		r.KeepMonthly = def.KeepMonthly
	} else if r.KeepMonthly > 12 {
		c.warnf("server.backup.retention.keep_monthly %d exceeds recommended 12", r.KeepMonthly)
	}
	if r.KeepYearly < 0 {
		c.warnf("server.backup.retention.keep_yearly %d invalid, using default %d", r.KeepYearly, def.KeepYearly)
		r.KeepYearly = def.KeepYearly
	} else if r.KeepYearly > 2 {
		c.warnf("server.backup.retention.keep_yearly %d exceeds recommended 2", r.KeepYearly)
	}
	if r.MaxTotalSize == "" {
		r.MaxTotalSize = def.MaxTotalSize
	}
}

// validateGeoIP checks operator-authored GeoIP policy and preset values.
func (c *Config) validateGeoIP(def *Config) {
	g := &c.Server.GeoIP
	defaults := def.Server.GeoIP

	g.DenyCountries = c.normalizeCountryList(g.DenyCountries, "geoip.deny_countries")
	g.AllowCountries = c.normalizeCountryList(g.AllowCountries, "geoip.allow_countries")
	if g.UnknownBehavior != "allow" && g.UnknownBehavior != "block" {
		c.warnf("invalid geoip.unknown_behavior %q, using %q", g.UnknownBehavior, defaults.UnknownBehavior)
		g.UnknownBehavior = defaults.UnknownBehavior
	}
	if g.TorBehavior != "allow" && g.TorBehavior != "block" {
		c.warnf("invalid geoip.tor_behavior %q, using %q", g.TorBehavior, defaults.TorBehavior)
		g.TorBehavior = defaults.TorBehavior
	}
	g.ContentRestrictions = c.normalizeGeoIPRestrictions(g.ContentRestrictions)
	g.Presets = c.normalizeGeoIPPresets(g.Presets)

	// PART 20: allow_countries wins when both are set. The losing list
	// is kept in the document so the operator can see what they wrote,
	// but the warning records which one actually applies.
	if len(g.AllowCountries) > 0 && len(g.DenyCountries) > 0 {
		c.warnf("geoip.allow_countries and geoip.deny_countries are both set; allow_countries takes precedence")
	}

}

func (c *Config) normalizeGeoIPRestrictions(input map[string][]string) map[string][]string {
	if input == nil {
		return map[string][]string{}
	}
	output := make(map[string][]string, len(input))
	for rawCountry, rawIDs := range input {
		country := strings.ToUpper(strings.TrimSpace(rawCountry))
		if country != "UNKNOWN" && country != "TOR" && (len(country) != 2 || !isAlphaOnly(country)) {
			c.warnf("invalid geoip.content_restrictions country key %q", rawCountry)
			continue
		}
		ids := make([]string, 0, len(rawIDs))
		seen := make(map[string]bool, len(rawIDs))
		for _, rawID := range rawIDs {
			id := strings.TrimSpace(rawID)
			if !validGeoIPContentID(id) {
				c.warnf("invalid geoip.content_restrictions content ID %q", rawID)
				continue
			}
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		output[country] = ids
	}
	return output
}

func (c *Config) normalizeGeoIPPresets(input map[string][]string) map[string][]string {
	if input == nil {
		return map[string][]string{}
	}
	output := make(map[string][]string, len(input))
	for rawName, countries := range input {
		name := strings.TrimSpace(rawName)
		if name == "" || strings.ContainsAny(name, "\r\n") {
			c.warnf("invalid geoip.presets name %q", rawName)
			continue
		}
		output[name] = c.normalizeCountryList(countries, "geoip.presets."+name)
	}
	return output
}

func validGeoIPContentID(value string) bool {
	resourceType, canonicalID, ok := strings.Cut(value, ":")
	if !ok || resourceType == "" || canonicalID == "" || strings.Contains(canonicalID, ":") {
		return false
	}
	if !GeoIPContentResourceTypeRegistered(resourceType) {
		return false
	}
	firstType := resourceType[0]
	if firstType < 'a' || firstType > 'z' {
		return false
	}
	for _, r := range resourceType[1:] {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	for i, r := range canonicalID {
		valid := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.'
		if !valid || i == 0 && (r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

var geoIPContentResourceTypes = map[string]struct{}{
	"cve":     {},
	"dataset": {},
}

// GeoIPContentResourceTypeRegistered reports whether a public content type
// has a registered immutable-ID route eligible for content restrictions.
func GeoIPContentResourceTypeRegistered(resourceType string) bool {
	_, registered := geoIPContentResourceTypes[resourceType]
	return registered
}

// normalizeCountryList upper-cases and de-duplicates a country list,
// dropping anything that is not an ISO 3166-1 alpha-2 code.
func (c *Config) normalizeCountryList(list []string, name string) []string {
	if len(list) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, raw := range list {
		code := strings.ToUpper(strings.TrimSpace(raw))
		if len(code) != 2 || !isAlphaOnly(code) {
			c.warnf("invalid %s entry %q, expected an ISO 3166-1 alpha-2 code", name, raw)
			continue
		}
		if seen[code] {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	return out
}

// isAlphaOnly reports whether s is made up only of ASCII letters.
func isAlphaOnly(s string) bool {
	for _, r := range s {
		if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
			return false
		}
	}
	return s != ""
}

// validateMetrics checks metrics.* per AI.md PART 21. Tokens
// are free-form secrets and are never checked for shape; an empty
// token simply disables that service per PART 21's "empty token =
// service disabled" rule.
func (c *Config) validateMetrics(def *Config) {
	m := &c.Metrics
	if m.DurationBuckets == nil {
		m.DurationBuckets = append([]float64(nil), def.Metrics.DurationBuckets...)
	}
	if m.SizeBuckets == nil {
		m.SizeBuckets = append([]float64(nil), def.Metrics.SizeBuckets...)
	}

	if len(m.DurationBuckets) == 0 {
		m.DurationBuckets = append([]float64(nil), def.Metrics.DurationBuckets...)
	}
	if len(m.SizeBuckets) == 0 {
		m.SizeBuckets = append([]float64(nil), def.Metrics.SizeBuckets...)
	}
	m.Auth = MetricsAuth{
		AllowUnauthenticated: m.AllowUnauthenticated,
		Tokens:               MetricsTokens{Prometheus: m.Prometheus.Token, Grafana: m.Grafana.Token, Loki: m.Loki.Token.Pull},
	}
	c.Server.Metrics = Metrics{
		Enabled: m.Enabled, Root: m.Root, Auth: m.Auth,
		IncludeSystem: m.IncludeSystem, IncludeRuntime: m.IncludeRuntime,
		DurationBuckets: append([]float64(nil), m.DurationBuckets...),
		SizeBuckets:     append([]float64(nil), m.SizeBuckets...),
	}
}

func (c *Config) validateRemoteMetrics() {
	loki := &c.Metrics.Loki
	loki.URL = strings.TrimSpace(loki.URL)
	loki.Tenant = strings.TrimSpace(loki.Tenant)
	loki.Username = strings.TrimSpace(loki.Username)
	loki.Environment = strings.TrimSpace(loki.Environment)
	if loki.Token.Pull == "" {
		loki.Token.Pull = c.Metrics.Auth.Tokens.Loki
	} else if c.Metrics.Auth.Tokens.Loki == "" {
		c.Metrics.Auth.Tokens.Loki = loki.Token.Pull
	}
	c.Metrics.Prometheus.Token = c.Metrics.Auth.Tokens.Prometheus
	c.Metrics.Grafana.Token = c.Metrics.Auth.Tokens.Grafana
	c.Metrics.Auth.Tokens.Loki = loki.Token.Pull
	c.Server.Metrics.Auth.Tokens = c.Metrics.Auth.Tokens
	if !loki.Enabled {
		return
	}
	parsed, err := url.Parse(loki.URL)
	if err != nil || !validLokiPushURL(parsed) || (loki.Username != "" && loki.Token.Push != "") || (loki.Username == "") != (loki.Password == "") {
		c.warnf("invalid metrics.loki settings, disabling outbound Loki")
		loki.Enabled = false
	}
}

func validLokiPushURL(parsed *url.URL) bool {
	if parsed == nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || !strings.HasSuffix(strings.TrimSuffix(parsed.Path, "/"), "/loki/api/v1/push") {
		return false
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return false
	}
	if parsed.Scheme == "http" {
		ip := net.ParseIP(parsed.Hostname())
		if ip != nil && !ip.IsPrivate() && !ip.IsLoopback() {
			return false
		}
	}
	return true
}

// ValidLokiPushURL reports whether raw is a safe full Loki push endpoint.
func ValidLokiPushURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && validLokiPushURL(parsed)
}

// validateBackup checks server.backup.* per AI.md PART 22. Encryption is
// enabled when a password is stored or compliance mode requires it.
func (c *Config) validateBackup(def *Config) {
	b := &c.Server.Backup
	c.validateBackupRetention(&b.Retention, def.Server.Backup.Retention)
	encryptionEnabled := b.Encryption.Password != "" || b.Compliance.Enabled
	if b.Encryption.Enabled != encryptionEnabled {
		if b.Compliance.Enabled && encryptionEnabled {
			c.warnf("backup.compliance.enabled requires backup.encryption.enabled; enabling encryption")
		}
		b.Encryption.Enabled = encryptionEnabled
	}
	if b.DiskThreshold < 1 || b.DiskThreshold > 99 {
		if b.DiskThreshold != 0 {
			c.warnf("invalid backup.disk_threshold %d, using %d", b.DiskThreshold, def.Server.Backup.DiskThreshold)
		}
		b.DiskThreshold = def.Server.Backup.DiskThreshold
	}
}

func (c *Config) validateRestore(def *Config) {
	r := &c.Server.Restore
	d := def.Server.Restore
	if r.MaxArchiveSize <= 0 {
		c.warnf("invalid restore.max_archive_size %s, using %s", r.MaxArchiveSize, d.MaxArchiveSize)
		r.MaxArchiveSize = d.MaxArchiveSize
	}
	if r.MaxExpandedSize <= 0 {
		c.warnf("invalid restore.max_expanded_size %s, using %s", r.MaxExpandedSize, d.MaxExpandedSize)
		r.MaxExpandedSize = d.MaxExpandedSize
	}
	if r.MaxFiles <= 0 {
		c.warnf("invalid restore.max_files %d, using %d", r.MaxFiles, d.MaxFiles)
		r.MaxFiles = d.MaxFiles
	}
	if r.MaxPathLength <= 0 {
		c.warnf("invalid restore.max_path_length %d, using %d", r.MaxPathLength, d.MaxPathLength)
		r.MaxPathLength = d.MaxPathLength
	}
}

// bandwidthRatePattern matches the "{n} KB"/"{n} MB" form PART 32.1
// accepts for tor's BandwidthRate and BandwidthBurst.
var bandwidthRatePattern = regexp.MustCompile(`^\d+\s*(KB|MB)$`)

// monthlyBandwidthPattern matches the "{n} GB"/"{n} TB"/"unlimited"
// form PART 32.1 accepts for max_monthly_bandwidth.
var monthlyBandwidthPattern = regexp.MustCompile(`^(\d+\s*(GB|TB)|unlimited)$`)

// validateTor checks server.tor.* per AI.md PART 32.1. Invalid optional
// values fall back to their defaults without changing the enabled flag.
func (c *Config) validateTor(def *Config) {
	t := &c.Server.Tor
	d := def.Server.Tor

	c.clampInt(&t.MaxCircuits, d.MaxCircuits, 1, 128, "server.tor.max_circuits")
	c.clampInt(&t.StartupTimeout, d.StartupTimeout, 10, 300, "server.tor.startup_timeout")
	c.clampInt(&t.CircuitTimeout, d.CircuitTimeout, 10, 300, "server.tor.circuit_timeout")
	c.clampInt(&t.BootstrapTimeout, d.BootstrapTimeout, 30, 600, "server.tor.bootstrap_timeout")
	c.clampInt(&t.MaxStreamsPerCircuit, d.MaxStreamsPerCircuit, 10, 500, "server.tor.max_streams_per_circuit")
	c.clampInt(&t.NumIntroPoints, d.NumIntroPoints, 3, 10, "server.tor.num_intro_points")
	c.clampInt(&t.VirtualPort, d.VirtualPort, 1, 65535, "server.tor.virtual_port")

	t.BandwidthRate = c.normalizeBandwidth(t.BandwidthRate, d.BandwidthRate, bandwidthRatePattern, "server.tor.bandwidth_rate")
	t.BandwidthBurst = c.normalizeBandwidth(t.BandwidthBurst, d.BandwidthBurst, bandwidthRatePattern, "server.tor.bandwidth_burst")
	t.MaxMonthlyBandwidth = c.normalizeBandwidth(t.MaxMonthlyBandwidth, d.MaxMonthlyBandwidth, monthlyBandwidthPattern, "server.tor.max_monthly_bandwidth")

	// A burst below the sustained rate is not a rate limit tor can
	// honor, so the pair is reset together rather than half-corrected.
	rate, rateErr := ParseByteSize(t.BandwidthRate)
	burst, burstErr := ParseByteSize(t.BandwidthBurst)
	if rateErr == nil && burstErr == nil && burst < rate {
		c.warnf("server.tor.bandwidth_burst %q is below server.tor.bandwidth_rate %q, using %q", t.BandwidthBurst, t.BandwidthRate, d.BandwidthBurst)
		t.BandwidthRate = d.BandwidthRate
		t.BandwidthBurst = d.BandwidthBurst
	}
}

// validateI2P checks server.i2p.* per AI.md PART 32.2. It preserves
// the resolved Enabled value, including the container-derived default.
func (c *Config) validateI2P(def *Config) {
	i := &c.Server.I2P
	d := def.Server.I2P

	if strings.TrimSpace(i.SAMAddress) == "" {
		i.SAMAddress = d.SAMAddress
	} else if _, _, err := net.SplitHostPort(i.SAMAddress); err != nil {
		c.warnf("invalid i2p.sam_address %q, using %q", i.SAMAddress, d.SAMAddress)
		i.SAMAddress = d.SAMAddress
	}

	c.clampInt(&i.VirtualPort, d.VirtualPort, 1, 65535, "i2p.virtual_port")
	c.clampInt(&i.InboundLength, d.InboundLength, 0, 7, "i2p.inbound_length")
	c.clampInt(&i.OutboundLength, d.OutboundLength, 0, 7, "i2p.outbound_length")
	c.clampInt(&i.InboundQuantity, d.InboundQuantity, 1, 16, "i2p.inbound_quantity")
	c.clampInt(&i.OutboundQuantity, d.OutboundQuantity, 1, 16, "i2p.outbound_quantity")
	c.clampInt(&i.SignatureType, d.SignatureType, 0, 11, "i2p.signature_type")
}

// clampInt replaces an out-of-range value with fallback and records a
// warning. A zero value is treated as "unset" and takes the fallback
// silently, which is what an omitted YAML key unmarshals to.
func (c *Config) clampInt(v *int, fallback, min, max int, name string) {
	if *v == 0 && min > 0 {
		*v = fallback
		return
	}
	if *v < min || *v > max {
		c.warnf("invalid %s %d, expected %d-%d, using %d", name, *v, min, max, fallback)
		*v = fallback
	}
}

// normalizeBandwidth trims and validates a bandwidth string against
// pattern, falling back to fallback when it does not match.
func (c *Config) normalizeBandwidth(value, fallback string, pattern *regexp.Regexp, name string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return fallback
	}
	if !pattern.MatchString(trimmed) {
		c.warnf("invalid %s %q, using %q", name, value, fallback)
		return fallback
	}
	return trimmed
}

// validateUpdate checks server.update.* per AI.md PART 23.
func (c *Config) validateUpdate(def *Config) {
	u := &c.Server.Update
	if u.Branch == "" {
		u.Branch = def.Server.Update.Branch
	} else if branch, ok := NormalizeUpdateBranch(u.Branch); ok {
		u.Branch = branch
	} else {
		c.warnf("invalid update.branch %q, using %q", u.Branch, def.Server.Update.Branch)
		u.Branch = def.Server.Update.Branch
	}
	if u.DeferDays < 0 {
		c.warnf("invalid update.defer_days %d, using %d", u.DeferDays, def.Server.Update.DeferDays)
		u.DeferDays = def.Server.Update.DeferDays
	}
}

// NormalizeUpdateBranch maps accepted rolling-channel aliases to the
// canonical value stored in configuration.
func NormalizeUpdateBranch(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "stable":
		return "stable", true
	case "beta":
		return "beta", true
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", true
	default:
		return "", false
	}
}

// validateNotifications checks the PART 18 toast position, toast
// duration, and SMTP TLS mode. It never rejects a Host, Username,
// Password, or From value: those are free-form and their
// applicability is decided by autodetection/connection testing at
// startup, not by shape here.
func (c *Config) validateNotifications(def *Config) {
	n := &c.Server.Notifications
	if n.RetentionDays < 1 || n.RetentionDays > 3650 {
		c.warnf("invalid notifications.retention_days %d, using %d", n.RetentionDays, def.Server.Notifications.RetentionDays)
		n.RetentionDays = def.Server.Notifications.RetentionDays
	}
	if n.DatabaseError.Failures < 1 {
		c.warnf("invalid notifications.database_error.failures %d, using %d", n.DatabaseError.Failures, def.Server.Notifications.DatabaseError.Failures)
		n.DatabaseError.Failures = def.Server.Notifications.DatabaseError.Failures
	}
	if n.DatabaseError.Repeat <= 0 {
		c.warnf("invalid notifications.database_error.repeat %v, using %v", n.DatabaseError.Repeat, def.Server.Notifications.DatabaseError.Repeat)
		n.DatabaseError.Repeat = def.Server.Notifications.DatabaseError.Repeat
	}
	if n.DiskLow.ThresholdPercent < 1 || n.DiskLow.ThresholdPercent > 100 {
		c.warnf("invalid notifications.disk_low.threshold_percent %d, using %d", n.DiskLow.ThresholdPercent, def.Server.Notifications.DiskLow.ThresholdPercent)
		n.DiskLow.ThresholdPercent = def.Server.Notifications.DiskLow.ThresholdPercent
	}
	if n.DiskLow.Repeat <= 0 {
		c.warnf("invalid notifications.disk_low.repeat %v, using %v", n.DiskLow.Repeat, def.Server.Notifications.DiskLow.Repeat)
		n.DiskLow.Repeat = def.Server.Notifications.DiskLow.Repeat
	}

	validPositions := []string{"top-right", "top-left", "bottom-right", "bottom-left"}
	if !contains(validPositions, strings.ToLower(n.WebUI.Position)) {
		c.warnf("invalid notifications.webui.position %q, using %q", n.WebUI.Position, def.Server.Notifications.WebUI.Position)
		n.WebUI.Position = def.Server.Notifications.WebUI.Position
	}
	if n.WebUI.Duration < 0 {
		c.warnf("invalid notifications.webui.duration %v, using %v", n.WebUI.Duration, def.Server.Notifications.WebUI.Duration)
		n.WebUI.Duration = def.Server.Notifications.WebUI.Duration
	}
	if n.WebUI.WarningDuration < 0 {
		c.warnf("invalid notifications.webui.warning_duration %v, using %v", n.WebUI.WarningDuration, def.Server.Notifications.WebUI.WarningDuration)
		n.WebUI.WarningDuration = def.Server.Notifications.WebUI.WarningDuration
	}

	smtp := &n.Email.SMTP
	if smtp.Port == 0 {
		smtp.Port = def.Server.Notifications.Email.SMTP.Port
	} else if smtp.Port < 0 || smtp.Port > 65535 {
		c.warnf("invalid notifications.email.smtp.port %d, using %d", smtp.Port, def.Server.Notifications.Email.SMTP.Port)
		smtp.Port = def.Server.Notifications.Email.SMTP.Port
	}
	if smtp.TLS == "" {
		smtp.TLS = def.Server.Notifications.Email.SMTP.TLS
	} else if !contains(SMTPTLSModes, strings.ToLower(smtp.TLS)) {
		c.warnf("invalid notifications.email.smtp.tls %q, using %q", smtp.TLS, def.Server.Notifications.Email.SMTP.TLS)
		smtp.TLS = def.Server.Notifications.Email.SMTP.TLS
	}

	if n.Email.Events == nil {
		n.Email.Events = defaultNotificationEvents()
	}
}

// validateServer checks the core listen address, port, base URL, and
// identity strings.
func (c *Config) validateServer(def *Config) {
	s := &c.Server
	if s.PXE.MaxUploadBytes <= 0 {
		c.warnf("invalid server.pxe.max_upload_bytes %d, using %s", s.PXE.MaxUploadBytes, def.Server.PXE.MaxUploadBytes)
		s.PXE.MaxUploadBytes = def.Server.PXE.MaxUploadBytes
	}
	pruneAfter := s.Cluster.PruneAfter.Duration()
	if pruneAfter < 0 || pruneAfter > 0 && pruneAfter < time.Minute {
		c.warnf("invalid server.cluster.prune_after %s, using %s", pruneAfter, def.Server.Cluster.PruneAfter.Duration())
		s.Cluster.PruneAfter = def.Server.Cluster.PruneAfter
	}
	colorPreference := strings.ToLower(strings.TrimSpace(s.Output.Color))
	if colorPreference == "" || colorPreference == "auto" {
		s.Output.Color = colorPreference
	} else if _, err := ParseBool(colorPreference, false); err != nil {
		c.warnf("invalid server.output.color %q, using auto", s.Output.Color)
		s.Output.Color = "auto"
	} else {
		s.Output.Color = colorPreference
	}

	if !containsFold(ValidModes, s.Mode) {
		if strings.TrimSpace(s.Mode) != "" {
			c.warnf("invalid server.mode %q, using %q", s.Mode, def.Server.Mode)
		}
		s.Mode = def.Server.Mode
	}
	s.Mode = strings.ToLower(strings.TrimSpace(s.Mode))

	s.Listen = unbracketAddress(strings.TrimSpace(s.Listen))
	if strings.TrimSpace(s.Listen) == "" {
		s.Listen = def.Server.Listen
	} else if net.ParseIP(s.Listen) == nil && s.Listen != "localhost" {
		c.warnf("invalid server.listen %q, using %q", s.Listen, def.Server.Listen)
		s.Listen = def.Server.Listen
	}

	if s.Port < 1 || s.Port > 65535 {
		port := c.portFallback
		if port < 1 || port > 65535 {
			port = RandomUnusedPort()
		}
		if s.Port != 0 {
			c.warnf("invalid server.port %d, using random port %d", s.Port, port)
		} else {
			c.warnf("server.port not set, selected random port %d", port)
		}
		s.Port = port
	}

	s.BaseURL = NormalizeBaseURL(s.BaseURL)
	s.PublicOrigin = strings.TrimSpace(s.PublicOrigin)
	if s.PublicOrigin != "" && !ValidPublicOrigin(s.PublicOrigin) {
		c.warnf("invalid server.public_origin, treating it as unset")
		s.PublicOrigin = def.Server.PublicOrigin
	}
	if s.URLDetection.MinSamples < 1 {
		c.warnf("invalid server.url_detection.min_samples %d, using %d", s.URLDetection.MinSamples, def.Server.URLDetection.MinSamples)
		s.URLDetection.MinSamples = def.Server.URLDetection.MinSamples
	}
	if s.URLDetection.SampleWindow.Duration() <= 0 {
		c.warnf("invalid server.url_detection.sample_window %s, using %s", s.URLDetection.SampleWindow.Duration(), def.Server.URLDetection.SampleWindow.Duration())
		s.URLDetection.SampleWindow = def.Server.URLDetection.SampleWindow
	}

	if strings.TrimSpace(s.ApplicationName) == "" {
		s.ApplicationName = def.Server.ApplicationName
	}
	if strings.TrimSpace(s.ApplicationTagline) == "" {
		s.ApplicationTagline = def.Server.ApplicationTagline
	}

	if s.Security.EncryptionKeyVersion < 1 {
		s.Security.EncryptionKeyVersion = 1
	}
	c.validateBlocklists(def)
	c.validateSecurityAllowlist()
	c.validateSecurityIPBlock(def)
	c.requirePositiveDuration(&s.Auth.PartialSessionTTL, def.Server.Auth.PartialSessionTTL, "server.auth.partial_session_ttl")
	c.validateSecurityTokens(def)
	c.validateAccountLockout(def)
	c.validatePasswordPolicy(def)
	c.validateMFAPolicy(def)

	if !IsAdminPath(s.AdminPath) {
		if strings.TrimSpace(s.AdminPath) != "" {
			c.warnf("invalid server.admin_path %q, using %q", s.AdminPath, def.Server.AdminPath)
		}
		s.AdminPath = def.Server.AdminPath
	}

	if !IsRouteSegment(s.APIVersion) {
		if strings.TrimSpace(s.APIVersion) != "" {
			c.warnf("invalid server.api_version %q, using %q", s.APIVersion, def.Server.APIVersion)
		}
		s.APIVersion = def.Server.APIVersion
	}
	if s.SEO.Sitemap.MaxURLs < 1 || s.SEO.Sitemap.MaxURLs > 50000 {
		c.warnf("invalid server.seo.sitemap.max_urls %d, using %d", s.SEO.Sitemap.MaxURLs, def.Server.SEO.Sitemap.MaxURLs)
		s.SEO.Sitemap.MaxURLs = def.Server.SEO.Sitemap.MaxURLs
	}
	if s.SEO.Feed.MaxItems < 1 || s.SEO.Feed.MaxItems > 200 {
		c.warnf("invalid server.seo.feed.max_items %d, using %d", s.SEO.Feed.MaxItems, def.Server.SEO.Feed.MaxItems)
		s.SEO.Feed.MaxItems = def.Server.SEO.Feed.MaxItems
	}
	s.SEO.Feed.Title = strings.TrimSpace(s.SEO.Feed.Title)
}

func (c *Config) validateSecurityAllowlist() {
	entries := c.Server.Security.Allowlist
	if entries == nil {
		c.Server.Security.Allowlist = []AllowlistEntry{}
		return
	}
	seen := make(map[string]struct{}, len(entries))
	valid := make([]AllowlistEntry, 0, len(entries))
	for _, entry := range entries {
		prefix, err := normalizeAllowlistPrefix(entry.CIDR)
		if err != nil {
			c.warnf("invalid server.security.allowlist CIDR %q, omitting entry", entry.CIDR)
			continue
		}
		bits := prefix.Bits()
		if prefix.Addr().Is4() && bits <= 7 || prefix.Addr().Is6() && bits <= 15 {
			c.warnf("overly broad server.security.allowlist CIDR %q, omitting entry", entry.CIDR)
			continue
		}
		cidr := prefix.String()
		if _, duplicate := seen[cidr]; duplicate {
			c.warnf("duplicate server.security.allowlist CIDR %q, omitting duplicate", cidr)
			continue
		}
		entry.CIDR = cidr
		entry.Description = strings.TrimSpace(entry.Description)
		if entry.Description == "" {
			entry.Description = "(no description)"
		}
		entry.AddedBy = "config"
		seen[cidr] = struct{}{}
		valid = append(valid, entry)
	}
	c.Server.Security.Allowlist = valid
}

func normalizeAllowlistPrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if prefix, err := netip.ParsePrefix(value); err == nil {
		addr := prefix.Addr()
		if addr.Is4In6() && prefix.Bits() >= 96 {
			return netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96).Masked(), nil
		}
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// NormalizeAllowlistCIDR returns the canonical CIDR for an IP or IP prefix.
func NormalizeAllowlistCIDR(value string) (string, error) {
	prefix, err := normalizeAllowlistPrefix(value)
	if err != nil {
		return "", err
	}
	return prefix.String(), nil
}

func (c *Config) validateBlocklists(def *Config) {
	settings := &c.Server.Security.Blocklists
	defaults := def.Server.Security.Blocklists
	settings.Action = strings.ToLower(strings.TrimSpace(settings.Action))
	if settings.Action != "reject" && settings.Action != "drop" {
		c.warnf("invalid server.security.blocklists.action %q, using %q", settings.Action, defaults.Action)
		settings.Action = defaults.Action
	}
	settings.RejectMessage = strings.TrimSpace(settings.RejectMessage)
	if settings.ExtraSources == nil {
		settings.ExtraSources = []SecurityBlocklistSource{}
	}
	seen := make(map[string]struct{}, len(settings.ExtraSources))
	valid := make([]SecurityBlocklistSource, 0, len(settings.ExtraSources))
	for _, source := range settings.ExtraSources {
		source.ID = strings.TrimSpace(source.ID)
		source.Type = strings.ToLower(strings.TrimSpace(source.Type))
		source.URL = strings.TrimSpace(source.URL)
		source.Format = strings.ToLower(strings.TrimSpace(source.Format))
		if source.Format == "" {
			source.Format = "auto"
		}
		if !validBlocklistID.MatchString(source.ID) || source.ID == "firehol_level1" {
			c.warnf("invalid server.security.blocklists.extra_sources id %q, omitting source", source.ID)
			continue
		}
		if _, duplicate := seen[source.ID]; duplicate {
			c.warnf("duplicate server.security.blocklists.extra_sources id %q, omitting duplicate", source.ID)
			continue
		}
		if source.Type != "ip" && source.Type != "domain" {
			c.warnf("invalid server.security.blocklists.extra_sources[%s].type, omitting source", source.ID)
			continue
		}
		if source.Format != "auto" && source.Format != "plain" && source.Format != "cidr" && source.Format != "hosts" {
			c.warnf("invalid server.security.blocklists.extra_sources[%s].format, omitting source", source.ID)
			continue
		}
		if source.Type == "domain" && (source.Format == "cidr" || source.Format == "hosts") {
			c.warnf("server.security.blocklists.extra_sources[%s].format requires type ip, omitting source", source.ID)
			continue
		}
		parsed, err := url.Parse(source.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
			c.warnf("invalid server.security.blocklists.extra_sources[%s].url, omitting source", source.ID)
			continue
		}
		if source.Enabled == nil {
			enabled := true
			source.Enabled = &enabled
		}
		seen[source.ID] = struct{}{}
		valid = append(valid, source)
	}
	settings.ExtraSources = valid
}

func (c *Config) validatePasswordPolicy(def *Config) {
	policy := &c.Server.Security.Password
	d := def.Server.Security.Password
	if policy.MinLength < 8 || policy.MinLength > 1024 {
		c.warnf("invalid server.security.password.min_length %d, using %d", policy.MinLength, d.MinLength)
		policy.MinLength = d.MinLength
	}
	if policy.MaxAgeDays < 0 {
		c.warnf("invalid server.security.password.max_age_days %d, using %d", policy.MaxAgeDays, d.MaxAgeDays)
		policy.MaxAgeDays = d.MaxAgeDays
	}
	if policy.HistoryCount < 0 {
		c.warnf("invalid server.security.password.history_count %d, using %d", policy.HistoryCount, d.HistoryCount)
		policy.HistoryCount = d.HistoryCount
	}
	compliance := c.Server.Compliance
	if compliance.HIPAA || compliance.SOC2 || compliance.PCIDSS {
		policy.MinLength = max(policy.MinLength, 12)
		policy.RequireUppercase = true
		policy.RequireNumber = true
		policy.RequireSpecial = true
		policy.MaxAgeDays = max(policy.MaxAgeDays, 90)
		policy.HistoryCount = max(policy.HistoryCount, 12)
	}
}

func (c *Config) validateMFAPolicy(def *Config) {
	policy := &c.Server.Security.MFA
	seen := make(map[string]struct{}, len(policy.Methods))
	for _, method := range policy.Methods {
		if method != "totp" && method != "passkey" {
			c.warnf("invalid server.security.mfa.methods, using documented defaults")
			policy.Methods = append([]string(nil), def.Server.Security.MFA.Methods...)
			return
		}
		if _, ok := seen[method]; ok {
			c.warnf("duplicate server.security.mfa.methods, using documented defaults")
			policy.Methods = append([]string(nil), def.Server.Security.MFA.Methods...)
			return
		}
		seen[method] = struct{}{}
	}
	if len(policy.Methods) == 0 {
		c.warnf("empty server.security.mfa.methods, using documented defaults")
		policy.Methods = append([]string(nil), def.Server.Security.MFA.Methods...)
	}
}

func (c *Config) validateAccountLockout(def *Config) {
	lockout := &c.Server.Security.AccountLockout
	d := def.Server.Security.AccountLockout
	if lockout.SoftLockAttempts <= 0 || lockout.HardLockAttempts <= lockout.SoftLockAttempts || lockout.PermanentLockAttempts <= lockout.HardLockAttempts {
		c.warnf("invalid server.security.account_lockout attempt thresholds, using documented defaults")
		*lockout = d
		return
	}
	if lockout.SoftLockWindow <= 0 {
		c.warnf("invalid server.security.account_lockout.soft_lock_window %s, using %s", lockout.SoftLockWindow, d.SoftLockWindow)
		lockout.SoftLockWindow = d.SoftLockWindow
	}
	if lockout.SoftLockDuration <= 0 {
		c.warnf("invalid server.security.account_lockout.soft_lock_duration %s, using %s", lockout.SoftLockDuration, d.SoftLockDuration)
		lockout.SoftLockDuration = d.SoftLockDuration
	}
	if lockout.HardLockWindow <= 0 {
		c.warnf("invalid server.security.account_lockout.hard_lock_window %s, using %s", lockout.HardLockWindow, d.HardLockWindow)
		lockout.HardLockWindow = d.HardLockWindow
	}
	if lockout.HardLockDuration <= 0 {
		c.warnf("invalid server.security.account_lockout.hard_lock_duration %s, using %s", lockout.HardLockDuration, d.HardLockDuration)
		lockout.HardLockDuration = d.HardLockDuration
	}
	if lockout.PermanentLockWindow <= 0 {
		c.warnf("invalid server.security.account_lockout.permanent_lock_window %s, using %s", lockout.PermanentLockWindow, d.PermanentLockWindow)
		lockout.PermanentLockWindow = d.PermanentLockWindow
	}
}

func (c *Config) validateSecurityIPBlock(def *Config) {
	settings := &c.Server.Security.IPBlock
	defaults := def.Server.Security.IPBlock
	if settings.FirstDuration <= 0 || settings.FirstDuration > Duration(365*24*time.Hour) {
		c.warnf("invalid server.security.ip_block.first_duration %s, using %s", settings.FirstDuration, defaults.FirstDuration)
		settings.FirstDuration = defaults.FirstDuration
	}
	if settings.MaxDuration < settings.FirstDuration || settings.MaxDuration > Duration(365*24*time.Hour) {
		c.warnf("invalid server.security.ip_block.max_duration %s, using %s", settings.MaxDuration, defaults.MaxDuration)
		settings.MaxDuration = defaults.MaxDuration
	}
	if settings.HistoryRetentionDays < 1 || settings.HistoryRetentionDays > 3650 {
		c.warnf("invalid server.security.ip_block.history_retention_days %d, using %d", settings.HistoryRetentionDays, defaults.HistoryRetentionDays)
		settings.HistoryRetentionDays = defaults.HistoryRetentionDays
	}
}

func (c *Config) validateSecurityTokens(def *Config) {
	tokens := &c.Server.Security.Tokens
	d := def.Server.Security.Tokens
	if tokens.DefaultExpiry < 0 {
		c.warnf("invalid server.security.tokens.default_expiry %s, using %s", tokens.DefaultExpiry, d.DefaultExpiry)
		tokens.DefaultExpiry = d.DefaultExpiry
	}
	if tokens.MaxExpiry <= 0 {
		c.warnf("invalid server.security.tokens.max_expiry %s, using %s", tokens.MaxExpiry, d.MaxExpiry)
		tokens.MaxExpiry = d.MaxExpiry
	}
	if tokens.DefaultExpiry > tokens.MaxExpiry {
		c.warnf("server.security.tokens.default_expiry %s exceeds max_expiry %s, using %s", tokens.DefaultExpiry, tokens.MaxExpiry, d.DefaultExpiry)
		tokens.DefaultExpiry = d.DefaultExpiry
	}
	if tokens.RotationReminder <= 0 {
		c.warnf("invalid server.security.tokens.rotation_reminder %s, using %s", tokens.RotationReminder, d.RotationReminder)
		tokens.RotationReminder = d.RotationReminder
	}
	if tokens.RotationReminder > tokens.MaxExpiry {
		c.warnf("server.security.tokens.rotation_reminder %s exceeds max_expiry %s, using %s", tokens.RotationReminder, tokens.MaxExpiry, tokens.MaxExpiry)
		tokens.RotationReminder = tokens.MaxExpiry
	}
	if c.Server.Security.Reports.RetentionDays < 1 {
		c.warnf("invalid server.security.reports.retention_days %d, using %d", c.Server.Security.Reports.RetentionDays, def.Server.Security.Reports.RetentionDays)
		c.Server.Security.Reports.RetentionDays = def.Server.Security.Reports.RetentionDays
	}
}

// IsRouteSegment reports whether s is usable as a single URL path
// segment under the AI.md PART 14 route rules: non-empty, lowercase,
// alphanumeric with interior hyphens, and no slashes or dots.
func IsRouteSegment(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '-':
		default:
			return false
		}
	}
	return true
}

// IsAdminPath reports whether s is a valid configurable admin path that
// does not collide with a fixed server route such as guest preferences.
func IsAdminPath(s string) bool {
	if len(s) < 2 || len(s) > 32 || !IsRouteSegment(s) {
		return false
	}
	_, reserved := reservedAdminPaths[s]
	return !reserved
}

// validateSSL checks the TLS listener settings from AI.md PART 15.
func (c *Config) validateSSL(def *Config) {
	s := &c.Server.SSL
	d := def.Server.SSL

	if s.Port < 0 || s.Port > 65535 {
		c.warnf("invalid server.ssl.port %d, disabling the HTTPS listener", s.Port)
		s.Port = 0
	}
	if s.Port != 0 && s.Port == c.Server.Port {
		c.warnf("server.ssl.port %d duplicates server.port, disabling the HTTPS listener", s.Port)
		s.Port = 0
	}

	if !containsFold(validTLSVersions, s.MinVersion) {
		if strings.TrimSpace(s.MinVersion) != "" {
			c.warnf("invalid server.ssl.min_version %q, using %q", s.MinVersion, d.MinVersion)
		}
		s.MinVersion = d.MinVersion
	} else {
		s.MinVersion = strings.ToUpper(strings.TrimSpace(s.MinVersion))
	}

	// A manual override needs both halves; one alone would silently
	// fall through to auto-detection and hide the misconfiguration.
	if (s.Cert == "") != (s.Key == "") {
		c.warnf("server.ssl.cert and server.ssl.key must be set together, falling back to certificate auto-detection")
		s.Cert = ""
		s.Key = ""
	}

	le := &s.LetsEncrypt
	if !containsFold(validACMEChallenges, le.Challenge) {
		if strings.TrimSpace(le.Challenge) != "" {
			c.warnf("invalid server.ssl.letsencrypt.challenge %q, using %q", le.Challenge, d.LetsEncrypt.Challenge)
		}
		le.Challenge = d.LetsEncrypt.Challenge
	} else {
		le.Challenge = strings.ToLower(strings.TrimSpace(le.Challenge))
	}
	if le.Enabled && strings.TrimSpace(le.Email) == "" {
		c.warnf("server.ssl.letsencrypt.enabled is set without an email address, disabling automatic certificates")
		le.Enabled = false
	}
}

// validateWeb checks the CORS and HSTS policy settings.
func (c *Config) validateWeb(def *Config) {
	w := &c.Web
	d := def.Web
	w.UI.Theme = strings.ToLower(strings.TrimSpace(w.UI.Theme))
	if w.UI.Theme == "" {
		w.UI.Theme = d.UI.Theme
	} else if w.UI.Theme != "dark" && w.UI.Theme != "light" && w.UI.Theme != "auto" {
		c.warnf("invalid web.ui.theme, using %q", d.UI.Theme)
		w.UI.Theme = d.UI.Theme
	}
	w.UI.Accent = strings.TrimSpace(w.UI.Accent)
	if w.UI.Accent != "" && !validAccentColor.MatchString(w.UI.Accent) {
		c.warnf("invalid web.ui.accent, using the built-in color")
		w.UI.Accent = ""
	}

	w.CORS = strings.TrimSpace(w.CORS)
	if err := ValidateCORS(w.CORS); err != nil {
		c.warnf("invalid web.cors, using %q: %v", d.CORS, err)
		w.CORS = d.CORS
	}
	sections := make([]LLMSSection, 0, min(len(w.LLMS.CustomSections), 10))
	for i, section := range w.LLMS.CustomSections {
		section.Title = strings.TrimSpace(section.Title)
		name := section.Title
		if name == "" {
			name = fmt.Sprintf("custom_sections[%d]", i)
		}
		if i >= 10 || utf8.RuneCountInString(section.Title) < 1 || utf8.RuneCountInString(section.Title) > 80 || utf8.RuneCountInString(section.Content) > 4096 {
			c.warnf("invalid web.llms.custom_sections item %q, dropping it", name)
			continue
		}
		sections = append(sections, section)
	}
	w.LLMS.CustomSections = sections
	if w.Announcements.Messages == nil {
		w.Announcements.Messages = []Announcement{}
	}
	if err := ValidateAnnouncements(w.Announcements); err != nil {
		c.warnf("invalid web.announcements, using defaults: %v", err)
		w.Announcements = d.Announcements
	}
	w.Robots.Allow = normalizeRobotsPaths(w.Robots.Allow, d.Robots.Allow, "web.robots.allow", c.warnf)
	w.Robots.Deny = normalizeRobotsPaths(w.Robots.Deny, d.Robots.Deny, "web.robots.deny", c.warnf)
	w.Security.ReportURL = strings.TrimSpace(w.Security.ReportURL)
	if !strings.HasPrefix(w.Security.ReportURL, "https://") {
		c.warnf("invalid web.security.report_url, using the GitHub private reporting URL")
		w.Security.ReportURL = d.Security.ReportURL
	}
	servers := make([]string, 0, len(w.Security.Keyservers))
	for _, host := range w.Security.Keyservers {
		host = strings.TrimSpace(host)
		if host == "" || strings.ContainsAny(host, "/:@?#") || strings.Contains(host, "://") {
			c.warnf("invalid web.security.keyservers entry, dropping it")
			continue
		}
		servers = append(servers, strings.ToLower(host))
	}
	w.Security.Keyservers = servers

	if w.HSTS.MaxAge < 0 {
		c.warnf("invalid web.hsts.max_age_seconds %d, using %d", w.HSTS.MaxAge, d.HSTS.MaxAge)
		w.HSTS.MaxAge = d.HSTS.MaxAge
	}
	// Preload is only honored by browsers with a long max-age and the
	// includeSubDomains directive, so an incomplete set is corrected.
	if w.HSTS.Preload && (!w.HSTS.IncludeSubdomains || w.HSTS.MaxAge < 31536000) {
		c.warnf("web.hsts.preload requires include_subdomains and a max_age of at least 31536000, dropping preload")
		w.HSTS.Preload = false
	}
	if w.Reports.RateLimitPerMinute <= 0 || w.Reports.RateLimitPerMinute > 60000 {
		c.warnf("invalid web.reports.rate_limit_per_minute, using %d", d.Reports.RateLimitPerMinute)
		w.Reports.RateLimitPerMinute = d.Reports.RateLimitPerMinute
	}
	if w.Reports.RateLimitPerIPBurst <= 0 || w.Reports.RateLimitPerIPBurst > 10000 {
		c.warnf("invalid web.reports.rate_limit_per_ip_burst, using %d", d.Reports.RateLimitPerIPBurst)
		w.Reports.RateLimitPerIPBurst = d.Reports.RateLimitPerIPBurst
	}
	if w.Headers.NELMaxAgeSeconds < 0 {
		c.warnf("invalid web.headers.nel_max_age_seconds, using %d", d.Headers.NELMaxAgeSeconds)
		w.Headers.NELMaxAgeSeconds = d.Headers.NELMaxAgeSeconds
	}
	if math.IsNaN(w.Headers.NELSampleRate) || math.IsInf(w.Headers.NELSampleRate, 0) || w.Headers.NELSampleRate < 0 || w.Headers.NELSampleRate > 1 {
		c.warnf("invalid web.headers.nel_sample_rate, using %g", d.Headers.NELSampleRate)
		w.Headers.NELSampleRate = d.Headers.NELSampleRate
	}
	if math.IsNaN(w.CSP.ReportsSampleRate) || math.IsInf(w.CSP.ReportsSampleRate, 0) || w.CSP.ReportsSampleRate < 0 || w.CSP.ReportsSampleRate > 1 {
		c.warnf("invalid web.csp.reports_sample_rate, using %g", d.CSP.ReportsSampleRate)
		w.CSP.ReportsSampleRate = d.CSP.ReportsSampleRate
	}
}

// ValidateCORS accepts the documented wildcard, disable value, resolution
// keywords, and comma-separated HTTP origins.
func ValidateCORS(value string) error {
	value = strings.TrimSpace(value)
	if value == "" || value == "*" {
		return nil
	}
	parts := strings.Split(value, ",")
	for _, raw := range parts {
		part := strings.TrimSpace(raw)
		if part == "" {
			return fmt.Errorf("empty origin")
		}
		switch strings.ToLower(part) {
		case "fqdn", "remote":
			continue
		case "*":
			return fmt.Errorf("wildcard cannot be combined with an origin list")
		}
		origin, err := url.Parse(part)
		if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Host == "" || origin.User != nil || (origin.Path != "" && origin.Path != "/") || origin.RawQuery != "" || origin.Fragment != "" {
			return fmt.Errorf("%q is not an HTTP origin", part)
		}
		host := origin.Hostname()
		if host == "" {
			return fmt.Errorf("%q has no hostname", part)
		}
		if net.ParseIP(host) == nil {
			if _, err := idna.Lookup.ToASCII(host); err != nil {
				return fmt.Errorf("%q has an invalid hostname", part)
			}
		}
		if port := origin.Port(); port != "" {
			value, err := strconv.Atoi(port)
			if err != nil || value < 1 || value > 65535 {
				return fmt.Errorf("%q has an invalid port", part)
			}
		}
	}
	return nil
}

func normalizeRobotsPaths(values, defaults []string, key string, warn func(string, ...any)) []string {
	if len(values) == 0 {
		return append([]string(nil), defaults...)
	}
	paths := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		clean := path.Clean(value)
		if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#") || strings.Contains(value, "..") || clean != value && clean+"/" != value {
			warn("invalid %s path %q, dropping it", key, value)
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		paths = append(paths, value)
	}
	if len(paths) == 0 {
		warn("%s has no valid paths, using documented defaults", key)
		return append([]string(nil), defaults...)
	}
	return paths
}

// validateCSRF checks server.csrf.* policy settings.
func (c *Config) validateCSRF(def *Config) {
	csrf := &c.Server.CSRF
	defaults := def.Server.CSRF
	csrf.Secure = strings.ToLower(strings.TrimSpace(csrf.Secure))
	if csrf.Secure != "auto" && csrf.Secure != "true" && csrf.Secure != "false" {
		c.warnf("invalid server.csrf.secure %q, using %q", csrf.Secure, defaults.Secure)
		csrf.Secure = defaults.Secure
	}
	if csrf.ExemptPaths == nil {
		csrf.ExemptPaths = append([]string(nil), defaults.ExemptPaths...)
	}
	kept := csrf.ExemptPaths[:0]
	for _, p := range csrf.ExemptPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			c.warnf("invalid server.csrf.exempt_paths entry %q, must start with /", p)
			continue
		}
		kept = append(kept, p)
	}
	csrf.ExemptPaths = kept
}

// containsFold reports whether list holds s, ignoring case and
// surrounding whitespace.
func containsFold(list []string, s string) bool {
	s = strings.TrimSpace(s)
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// validateUsers checks the Regular User subsystem settings from AI.md
// PART 34.
func (c *Config) validateUsers(def *Config) {
	u := &c.Server.Users
	d := def.Server.Users

	if !containsFold(validAccountModes, u.Registration.Mode) {
		c.warnf("invalid server.users.registration.mode %q, using %q", u.Registration.Mode, d.Registration.Mode)
		u.Registration.Mode = d.Registration.Mode
	}
	u.Registration.Mode = strings.ToLower(strings.TrimSpace(u.Registration.Mode))

	if u.Registration.InviteExpirationDays <= 0 {
		c.warnf("invalid server.users.registration.invite_expiration_days %d, using %d", u.Registration.InviteExpirationDays, d.Registration.InviteExpirationDays)
		u.Registration.InviteExpirationDays = d.Registration.InviteExpirationDays
	}

	u.Registration.AllowedDomains = normalizeDomainList(u.Registration.AllowedDomains)
	u.Registration.BlockedDomains = normalizeDomainList(u.Registration.BlockedDomains)
	u.UsernameBlocklistExtra = normalizeUsernameBlocklist(u.UsernameBlocklistExtra)

	c.requirePositiveDuration(&u.Auth.SessionDuration, d.Auth.SessionDuration, "server.users.auth.session_duration")

	if u.Auth.PasswordMinLength < MinPasswordLength {
		c.warnf("invalid server.users.auth.password_min_length %d, using %d", u.Auth.PasswordMinLength, d.Auth.PasswordMinLength)
		u.Auth.PasswordMinLength = d.Auth.PasswordMinLength
	}

	if u.Auth.Require2FA && !u.Auth.Allow2FA {
		c.warnf("server.users.auth.require_2fa is set while allow_2fa is not, enabling allow_2fa")
		u.Auth.Allow2FA = true
	}

	if u.Tokens.MaxPerUser < 0 {
		c.warnf("invalid server.users.tokens.max_per_user %d, using %d", u.Tokens.MaxPerUser, d.Tokens.MaxPerUser)
		u.Tokens.MaxPerUser = d.Tokens.MaxPerUser
	}

	if u.Tokens.ExpirationDays < 0 {
		c.warnf("invalid server.users.tokens.expiration_days %d, using %d", u.Tokens.ExpirationDays, d.Tokens.ExpirationDays)
		u.Tokens.ExpirationDays = d.Tokens.ExpirationDays
	}
	maxTokenExpiry := c.Server.Security.Tokens.MaxExpiry.Duration()
	if u.Tokens.ExpirationDays > 0 && maxTokenExpiry > 0 && time.Duration(u.Tokens.ExpirationDays)*24*time.Hour > maxTokenExpiry {
		c.warnf("server.users.tokens.expiration_days %d exceeds server.security.tokens.max_expiry %s, using %d", u.Tokens.ExpirationDays, c.Server.Security.Tokens.MaxExpiry, d.Tokens.ExpirationDays)
		u.Tokens.ExpirationDays = d.Tokens.ExpirationDays
	}

	if !containsFold(validVisibilities, u.Profile.DefaultVisibility) {
		c.warnf("invalid server.users.profile.default_visibility %q, using %q", u.Profile.DefaultVisibility, d.Profile.DefaultVisibility)
		u.Profile.DefaultVisibility = d.Profile.DefaultVisibility
	}
	u.Profile.DefaultVisibility = strings.ToLower(strings.TrimSpace(u.Profile.DefaultVisibility))
}

// validateOrgs checks the organization settings from AI.md PART 35.
// Organizations build on Regular Users, so the section is forced off
// when users are disabled.
func (c *Config) validateOrgs(def *Config) {
	o := &c.Server.Orgs
	d := def.Server.Orgs

	if o.Enabled && !c.Server.Users.Enabled {
		c.warnf("server.orgs.enabled requires server.users.enabled, disabling organizations")
		o.Enabled = false
	}

	if !containsFold(validAccountModes, o.Creation.Mode) {
		c.warnf("invalid server.orgs.creation.mode %q, using %q", o.Creation.Mode, d.Creation.Mode)
		o.Creation.Mode = d.Creation.Mode
	}
	o.Creation.Mode = strings.ToLower(strings.TrimSpace(o.Creation.Mode))

	if o.Creation.MaxPerUser < 0 {
		c.warnf("invalid server.orgs.creation.max_per_user %d, using %d", o.Creation.MaxPerUser, d.Creation.MaxPerUser)
		o.Creation.MaxPerUser = d.Creation.MaxPerUser
	}

	if !containsFold(validVisibilities, o.Profile.DefaultVisibility) {
		c.warnf("invalid server.orgs.profile.default_visibility %q, using %q", o.Profile.DefaultVisibility, d.Profile.DefaultVisibility)
		o.Profile.DefaultVisibility = d.Profile.DefaultVisibility
	}
	o.Profile.DefaultVisibility = strings.ToLower(strings.TrimSpace(o.Profile.DefaultVisibility))

	if !containsFold(validOrgRoles, o.Members.DefaultRole) {
		c.warnf("invalid server.orgs.members.default_role %q, using %q", o.Members.DefaultRole, d.Members.DefaultRole)
		o.Members.DefaultRole = d.Members.DefaultRole
	}
	o.Members.DefaultRole = strings.ToLower(strings.TrimSpace(o.Members.DefaultRole))

	// An owner is created with the organization, so it can never be the
	// role handed to somebody joining an existing organization.
	if o.Members.DefaultRole == "owner" {
		c.warnf("server.orgs.members.default_role cannot be owner, using %q", d.Members.DefaultRole)
		o.Members.DefaultRole = d.Members.DefaultRole
	}
}

// validateCustomDomains checks the policy settings for the PART 36 feature
// activated by SPEC.md. These values never enable or disable the feature.
func (c *Config) validateCustomDomains(def *Config) {
	cd := &c.Server.Features.CustomDomains
	d := def.Server.Features.CustomDomains

	if cd.MaxDomainsPerUser < 0 {
		c.warnf("invalid server.features.custom_domains.max_domains_per_user %d, using %d", cd.MaxDomainsPerUser, d.MaxDomainsPerUser)
		cd.MaxDomainsPerUser = d.MaxDomainsPerUser
	}

	if cd.MaxDomainsPerOrg < 0 {
		c.warnf("invalid server.features.custom_domains.max_domains_per_org %d, using %d", cd.MaxDomainsPerOrg, d.MaxDomainsPerOrg)
		cd.MaxDomainsPerOrg = d.MaxDomainsPerOrg
	}

	if !cd.AllowApex && !cd.AllowSubdomain && !cd.AllowWildcard {
		c.warnf("server.features.custom_domains allows no domain shape, re-enabling apex and subdomain")
		cd.AllowApex = true
		cd.AllowSubdomain = true
	}

	c.requirePositiveDuration(&cd.VerificationTTL, d.VerificationTTL, "server.features.custom_domains.verification_ttl")

	cd.Reserved = normalizeDomainList(cd.Reserved)

	// A pattern that does not compile would silently accept every domain
	// it was meant to block, so it is dropped with a warning instead.
	patterns := make([]string, 0, len(cd.BlockedPatterns))
	for _, p := range cd.BlockedPatterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, err := regexp.Compile(p); err != nil {
			c.warnf("invalid server.features.custom_domains.blocked_patterns entry %q, dropping it", p)
			continue
		}
		patterns = append(patterns, p)
	}
	cd.BlockedPatterns = patterns
}

// validateDDNSProvider normalizes the operator-designated DDNS parent zones.
func (c *Config) validateDDNSProvider(def *Config) {
	provider := &c.Server.Features.DDNS
	d := def.Server.Features.DDNS
	if provider.MaxHostsPerUser < 0 {
		c.warnf("invalid server.features.ddns.max_hosts_per_user %d, using %d", provider.MaxHostsPerUser, d.MaxHostsPerUser)
		provider.MaxHostsPerUser = d.MaxHostsPerUser
	}
	zones := make([]string, 0, len(provider.ParentZones))
	seen := make(map[string]struct{}, len(provider.ParentZones))
	for _, raw := range provider.ParentZones {
		zone, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		zone = strings.ToLower(zone)
		if err != nil || !validDDNSParentZone(zone) {
			c.warnf("invalid server.features.ddns.parent_zones entry %q, dropping it", raw)
			continue
		}
		if _, ok := seen[zone]; ok {
			continue
		}
		seen[zone] = struct{}{}
		zones = append(zones, zone)
	}
	provider.ParentZones = zones
}

func validDDNSParentZone(zone string) bool {
	if !isPlausibleHostname(zone) || net.ParseIP(zone) != nil {
		return false
	}
	for _, label := range strings.Split(zone, ".") {
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

// normalizeDomainList lowercases, trims, and drops empty entries from a
// configured list of domains.
func normalizeDomainList(list []string) []string {
	out := make([]string, 0, len(list))
	for _, entry := range list {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func normalizeUsernameBlocklist(list []string) []string {
	out := make([]string, 0, len(list))
	for _, entry := range list {
		entry = norm.NFKC.String(strings.ToLower(strings.TrimSpace(entry)))
		if entry != "" {
			out = append(out, entry)
		}
	}
	return out
}

// validateLimits checks the request size and timeout limits.
func (c *Config) validateLimits(def *Config) {
	if c.Limit.MaxActiveRequests != nil && (*c.Limit.MaxActiveRequests < 1 || *c.Limit.MaxActiveRequests > 65536) {
		c.warnf("invalid limit.max_active_requests %d, using the CPU-scaled default", *c.Limit.MaxActiveRequests)
		c.Limit.MaxActiveRequests = nil
	}
	if c.Limit.MaxBodySize <= 0 {
		c.warnf("invalid limit.max_body_size %d, using %s", c.Limit.MaxBodySize, def.Limit.MaxBodySize)
		c.Limit.MaxBodySize = def.Limit.MaxBodySize
	}
	c.requirePositiveDuration(&c.Limit.ReadTimeout, def.Limit.ReadTimeout, "limit.read_timeout")
	c.requirePositiveDuration(&c.Limit.WriteTimeout, def.Limit.WriteTimeout, "limit.write_timeout")
	c.requirePositiveDuration(&c.Limit.IdleTimeout, def.Limit.IdleTimeout, "limit.idle_timeout")
	c.ApplyLimitSettings()
}

// validateCompression checks the compression level and MIME list.
func (c *Config) validateCompression(def *Config) {
	comp := &c.Server.Compression
	if comp.Level < 1 || comp.Level > 9 {
		c.warnf("invalid server.compression.level %d, using %d", comp.Level, def.Server.Compression.Level)
		comp.Level = def.Server.Compression.Level
	}
	if len(comp.Types) == 0 {
		comp.Types = append([]string(nil), DefaultCompressionTypes...)
	}
}

// validateSession checks the cookie names, lifetimes, and attributes
// for both session audiences.
func (c *Config) validateSession(def *Config) {
	s := &c.Server.Session
	d := def.Server.Session

	c.validateSessionScope(&s.Admin, d.Admin, "admin")
	c.validateSessionScope(&s.User, d.User, "user")

	if !contains(validSecure, strings.ToLower(s.Secure)) {
		c.warnf("invalid server.session.secure %q, using %q", s.Secure, d.Secure)
		s.Secure = d.Secure
	} else {
		s.Secure = strings.ToLower(s.Secure)
	}

	if !contains(validSameSite, strings.ToLower(s.SameSite)) {
		c.warnf("invalid server.session.same_site %q, using %q", s.SameSite, d.SameSite)
		s.SameSite = d.SameSite
	} else {
		s.SameSite = strings.ToLower(s.SameSite)
	}
}

// validateSessionScope checks one session audience.
func (c *Config) validateSessionScope(s *SessionScope, d SessionScope, name string) {
	if strings.TrimSpace(s.CookieName) == "" {
		s.CookieName = d.CookieName
	}
	c.requirePositiveDuration(&s.MaxAge, d.MaxAge, "server.session."+name+".max_age")
	c.requirePositiveDuration(&s.IdleTimeout, d.IdleTimeout, "server.session."+name+".idle_timeout")

	if s.IdleTimeout > s.MaxAge {
		c.warnf("server.session.%s.idle_timeout exceeds max_age, clamping to %s", name, s.MaxAge)
		s.IdleTimeout = s.MaxAge
	}
}

// validateRateLimit checks every rate-limit bucket and the global
// burst ceiling.
func (c *Config) validateRateLimit(def *Config) {
	r := &c.Server.RateLimit
	d := def.Server.RateLimit

	c.validateBucket(&r.Read, d.Read, "limit.read")
	c.validateBucket(&r.Write, d.Write, "limit.write")
	c.validateBucket(&r.Health, d.Health, "limit.health")
	c.validateLimitBucket(&c.Limit.Strict, def.Limit.Strict, "limit.strict")
	c.validateLimitBucket(&c.Limit.FileUpload, def.Limit.FileUpload, "limit.file_upload")
	c.validateBucket(&r.Auth.Login, d.Auth.Login, "limit.auth_failures")
	for _, setting := range []struct {
		key      string
		value    *int
		fallback int
	}{
		{"limit.auth_failures.prefix_requests", &c.Limit.AuthFailures.PrefixRequests, 20},
		{"limit.auth_failures.global_requests", &c.Limit.AuthFailures.GlobalRequests, 1000},
	} {
		if *setting.value < 1 || *setting.value > 1_000_000 {
			c.warnf("invalid %s %d, using %d", setting.key, *setting.value, setting.fallback)
			*setting.value = setting.fallback
		}
	}

	if r.GlobalBurst < 1 || r.GlobalBurst > 1_000_000 {
		c.warnf("invalid limit.global_burst %d, using %d", r.GlobalBurst, d.GlobalBurst)
		r.GlobalBurst = d.GlobalBurst
	}
	c.SetRateLimit(*r)
}

func (c *Config) validateLimitBucket(bucket *LimitBucket, fallback LimitBucket, name string) {
	if bucket.Requests < 1 || bucket.Requests > 1_000_000 {
		c.warnf("invalid %s.requests %d, using %d", name, bucket.Requests, fallback.Requests)
		bucket.Requests = fallback.Requests
	}
	if bucket.Window < 1 || bucket.Window > 86400 {
		c.warnf("invalid %s.window %d, using %d", name, bucket.Window, fallback.Window)
		bucket.Window = fallback.Window
	}
}

func (c *Config) prepareLimitSettings(def *Config) {
	canonical := false
	for key := range c.sources {
		if strings.HasPrefix(key, "limit.") {
			canonical = true
			break
		}
	}
	rootChanged := c.Limit != def.Limit
	legacyChanged := c.Server.RateLimit.Read != def.Server.RateLimit.Read || c.Server.RateLimit.Write != def.Server.RateLimit.Write || c.Server.RateLimit.Health != def.Server.RateLimit.Health || c.Server.RateLimit.GlobalBurst != def.Server.RateLimit.GlobalBurst || c.Server.RateLimit.Auth.Login != def.Server.RateLimit.Auth.Login || c.Server.Limits != def.Server.Limits
	if canonical || rootChanged || !legacyChanged {
		c.ApplyLimitSettings()
		return
	}
	c.SetRateLimit(c.Server.RateLimit)
	c.Limit.MaxBodySize = c.Server.Limits.MaxBodySize
	c.Limit.ReadTimeout = c.Server.Limits.ReadTimeout
	c.Limit.WriteTimeout = c.Server.Limits.WriteTimeout
	c.Limit.IdleTimeout = c.Server.Limits.IdleTimeout
}

// validateBucket checks one sliding-window rule.
func (c *Config) validateBucket(b *RateBucket, d RateBucket, name string) {
	if b.Requests < 1 || b.Requests > 1_000_000 {
		c.warnf("invalid %s.requests %d, using %d", name, b.Requests, d.Requests)
		b.Requests = d.Requests
	}
	if b.Window <= 0 || b.Window > Duration(86400*time.Second) {
		c.warnf("invalid %s.window %s, using %s", name, b.Window, d.Window)
		b.Window = d.Window
	}
}

// validateI18n checks the language settings, guaranteeing the default
// language is always present in the supported list.
func (c *Config) validateI18n(def *Config) {
	i := &c.Server.I18n
	if strings.TrimSpace(i.DefaultLanguage) == "" {
		i.DefaultLanguage = def.Server.I18n.DefaultLanguage
	}
	i.DefaultLanguage = strings.ToLower(i.DefaultLanguage)
	if !i18n.IsSupported(i.DefaultLanguage) {
		c.warnf("unsupported server.i18n.default_language %q, using %q", i.DefaultLanguage, def.Server.I18n.DefaultLanguage)
		i.DefaultLanguage = def.Server.I18n.DefaultLanguage
	}

	if len(i.Supported) == 0 {
		i.Supported = append([]string(nil), def.Server.I18n.Supported...)
	} else {
		kept := i.Supported[:0]
		for _, lang := range i.Supported {
			lang = strings.ToLower(strings.TrimSpace(lang))
			if lang == "" || !i18n.IsSupported(lang) {
				c.warnf("unsupported server.i18n.available_languages entry %q, removing it", lang)
				continue
			}
			if !contains(kept, lang) {
				kept = append(kept, lang)
			}
		}
		i.Supported = kept
	}
	for _, lang := range i18n.RequiredLanguages() {
		if !contains(i.Supported, lang) {
			c.warnf("required language %q missing from available_languages, adding it", lang)
			i.Supported = append(i.Supported, lang)
		}
	}
	if !contains(i.Supported, i.DefaultLanguage) {
		c.warnf("server.i18n.default_language %q missing from available_languages, adding it", i.DefaultLanguage)
		i.Supported = append([]string{i.DefaultLanguage}, i.Supported...)
	}

	if strings.TrimSpace(i.FallbackLanguage) == "" {
		i.FallbackLanguage = def.Server.I18n.FallbackLanguage
	}
	i.FallbackLanguage = strings.ToLower(i.FallbackLanguage)
	if !i18n.IsSupported(i.FallbackLanguage) {
		c.warnf("unsupported server.i18n.fallback_language %q, using %q", i.FallbackLanguage, def.Server.I18n.FallbackLanguage)
		i.FallbackLanguage = def.Server.I18n.FallbackLanguage
	}
	if !contains(i.Supported, i.FallbackLanguage) {
		c.warnf("server.i18n.fallback_language %q missing from available_languages, adding it", i.FallbackLanguage)
		i.Supported = append(i.Supported, i.FallbackLanguage)
	}

	if strings.TrimSpace(i.CookieName) == "" {
		i.CookieName = def.Server.I18n.CookieName
	}
	if i.CookieMaxAge <= 0 {
		c.warnf("invalid server.i18n.cookie_max_age %v, using %v", i.CookieMaxAge, def.Server.I18n.CookieMaxAge)
		i.CookieMaxAge = def.Server.I18n.CookieMaxAge
	}
}

// validateCache checks the cache driver and connection settings.
func (c *Config) validateCache(def *Config) {
	ca := &c.Server.Cache
	d := def.Server.Cache

	ca.Type = strings.ToLower(strings.TrimSpace(ca.Type))
	if ca.Type == "" {
		ca.Type = d.Type
	} else if !contains(validCacheTypes, ca.Type) {
		c.warnf("invalid server.cache.type %q, using %q", ca.Type, d.Type)
		ca.Type = d.Type
	}
	if strings.TrimSpace(ca.URL) != "" {
		if ca.Type == "none" {
			c.warnf("server.cache.url is ignored when server.cache.type is none")
			ca.URL = ""
		} else if driver := cacheDriverForURL(ca.URL); driver == "" {
			c.warnf("invalid server.cache.url, using the configured cache fields")
			ca.URL = ""
		} else {
			ca.Type = driver
		}
	}

	if strings.TrimSpace(ca.Host) == "" {
		ca.Host = d.Host
	}
	if ca.Port < 1 || ca.Port > 65535 {
		c.warnf("invalid server.cache.port %d, using %d", ca.Port, d.Port)
		ca.Port = d.Port
	}
	if ca.DB < 0 {
		c.warnf("invalid server.cache.db %d, using %d", ca.DB, d.DB)
		ca.DB = d.DB
	}
	if ca.PoolSize < 1 {
		c.warnf("invalid server.cache.pool_size %d, using %d", ca.PoolSize, d.PoolSize)
		ca.PoolSize = d.PoolSize
	}
	if ca.MinIdle < 0 {
		c.warnf("invalid server.cache.min_idle %d, using %d", ca.MinIdle, d.MinIdle)
		ca.MinIdle = d.MinIdle
	}
	if ca.MinIdle > ca.PoolSize {
		c.warnf("server.cache.min_idle exceeds pool_size, clamping to %d", ca.PoolSize)
		ca.MinIdle = ca.PoolSize
	}
	c.requirePositiveDuration(&ca.Timeout, d.Timeout, "server.cache.timeout")
	c.requirePositiveDuration(&ca.TTL, d.TTL, "server.cache.ttl")
	if strings.TrimSpace(ca.Prefix) == "" {
		ca.Prefix = d.Prefix
	}
	for _, file := range []*string{&ca.TLSCA, &ca.TLSCert, &ca.TLSKey} {
		if strings.TrimSpace(*file) == "" {
			*file = ""
			continue
		}
		normalized := strings.ReplaceAll(strings.TrimSpace(*file), "\\", "/")
		cleaned := path.Clean(normalized)
		if path.IsAbs(cleaned) || cleaned == ".." || strings.HasPrefix(cleaned, "../") || (len(cleaned) >= 2 && cleaned[1] == ':') {
			c.warnf("invalid server.cache TLS file path, ignoring it")
			*file = ""
			continue
		}
		*file = cleaned
	}
}

// validateLogs checks the log level and every per-file format,
// rotation, and retention policy.
func (c *Config) validateLogs(def *Config) {
	l := &c.Logs
	d := def.Logs

	l.Level = strings.ToLower(strings.TrimSpace(l.Level))
	if l.Level != "" && !contains(validLogLevels, l.Level) {
		c.warnf("invalid log.level %q, using %q", l.Level, d.Level)
		l.Level = d.Level
	}
	if !ValidRotate(l.Rotate) {
		c.warnf("invalid log.rotate %q, using %q", l.Rotate, d.Rotate)
		l.Rotate = d.Rotate
	}
	if !ValidKeep(l.Keep) {
		c.warnf("invalid log.keep %q, using %q", l.Keep, d.Keep)
		l.Keep = d.Keep
	}
	if l.Access.Custom == "" {
		l.Access.Custom = l.Custom
	}
	if !ValidRotate(l.Access.Rotate) {
		c.warnf("invalid log.access.rotate %q, using %q", l.Access.Rotate, d.Access.Rotate)
		l.Access.Rotate = d.Access.Rotate
	}
	l.Access.LogFile.Rotate = l.Access.Rotate
	l.Access.Keep = l.Keep
	l.Server.Rotate, l.Server.Keep = l.Rotate, l.Keep
	l.Error.Rotate, l.Error.Keep = l.Rotate, l.Keep
	l.Security.Rotate, l.Security.Keep = l.Rotate, l.Keep
	l.Debug.Rotate, l.Debug.Keep = l.Rotate, l.Keep
	if !ValidRotate(l.Audit.Rotate) {
		c.warnf("invalid log.audit.rotate %q, using %q", l.Audit.Rotate, d.Audit.Rotate)
		l.Audit.Rotate = d.Audit.Rotate
	}
	if !ValidKeep(l.Audit.Keep) {
		c.warnf("invalid log.audit.keep %q, using %q", l.Audit.Keep, d.Audit.Keep)
		l.Audit.Keep = d.Audit.Keep
	}
	l.Audit.LogFile.Rotate, l.Audit.LogFile.Keep = l.Audit.Rotate, l.Audit.Keep

	c.validateLogFile(&l.Access.LogFile, d.Access.LogFile, validAccessFormats, "log.access")
	c.validateLogFile(&l.Server, d.Server, validTextFormats, "log.server")
	c.validateLogFile(&l.Error, d.Error, validTextFormats, "log.error")
	l.Audit.Group = strings.TrimSpace(l.Audit.Group)
	c.validateLogFile(&l.Security, d.Security, validSecurityFormats, "log.security")
	c.validateLogFile(&l.Debug.LogFile, d.Debug.LogFile, validTextFormats, "log.debug")
	if l.Protocol == nil {
		l.Protocol = DefaultProtocolLogs()
	}
	usedFiles := map[string]string{
		l.Access.Filename: "log.access", l.Server.Filename: "log.server",
		l.Error.Filename: "log.error", l.Audit.Filename: "log.audit",
		l.Security.Filename: "log.security", l.Debug.Filename: "log.debug",
	}
	for serviceID, streams := range l.Protocol {
		defaults, declared := protocolLogDefinitions[serviceID]
		if !declared {
			c.warnf("unknown log.protocol service %q", serviceID)
			delete(l.Protocol, serviceID)
			continue
		}
		for logID := range streams {
			if _, ok := defaults[logID]; !ok {
				c.warnf("unknown log.protocol.%s stream %q", serviceID, logID)
				delete(streams, logID)
			}
		}
	}
	defaultOwners := make(map[string]string)
	serviceIDs := make([]string, 0, len(protocolLogDefinitions))
	for serviceID, defaults := range protocolLogDefinitions {
		serviceIDs = append(serviceIDs, serviceID)
		for logID, file := range defaults {
			defaultOwners[file.Filename] = "log.protocol." + serviceID + "." + logID
		}
	}
	sort.Strings(serviceIDs)
	for _, serviceID := range serviceIDs {
		defaults := protocolLogDefinitions[serviceID]
		streams, ok := l.Protocol[serviceID]
		if !ok {
			streams = make(map[string]ProtocolLogFile, len(defaults))
			l.Protocol[serviceID] = streams
		}
		logIDs := make([]string, 0, len(defaults))
		for logID := range defaults {
			logIDs = append(logIDs, logID)
		}
		sort.Strings(logIDs)
		for _, logID := range logIDs {
			defaultFile := defaults[logID]
			file, exists := streams[logID]
			if !exists {
				file = defaultFile
			}
			name := "log.protocol." + serviceID + "." + logID
			file.Format = strings.ToLower(strings.TrimSpace(file.Format))
			if !validProtocolLogSlug(serviceID) || !validProtocolLogSlug(logID) {
				c.warnf("invalid protocol log identifier %q", name)
			}
			if !validProtocolLogFilename(file.Filename) {
				c.warnf("invalid %s.file, using %q", name, defaultFile.Filename)
				file.Filename = defaultFile.Filename
			}
			if owner, reserved := defaultOwners[file.Filename]; reserved && owner != name {
				fallback := uniqueProtocolLogFilename(defaultFile.Filename, serviceID, logID, name, usedFiles, defaultOwners)
				c.warnf("%s.file is reserved for %s, using %q", name, owner, fallback)
				file.Filename = fallback
			} else if previous, duplicate := usedFiles[file.Filename]; duplicate && previous != name {
				fallback := uniqueProtocolLogFilename(defaultFile.Filename, serviceID, logID, name, usedFiles, defaultOwners)
				c.warnf("%s.file duplicates %s, using %q", name, previous, fallback)
				file.Filename = fallback
			}
			usedFiles[file.Filename] = name
			formats := ProtocolLogFormats(serviceID, logID)
			if !contains(formats, file.Format) {
				c.warnf("invalid %s.type %q, using %q", name, file.Format, defaultFile.Format)
				file.Format = defaultFile.Format
			}
			file.Rotate, file.Keep = l.Rotate, l.Keep
			streams[logID] = file
		}
	}

	// The audit log must stay machine parseable, so json is the only
	// accepted format regardless of what the file requests.
	c.validateLogFile(&l.Audit.LogFile, d.Audit.LogFile, []string{"json"}, "log.audit")
	if l.Access.Custom == "" && l.Access.Format == "custom" {
		c.warnf("log.access.type is custom without log.access.custom or log.custom; using apache")
		l.Access.Format = "apache"
	}
	c.validateSyslog(&l.Syslog, d.Syslog)
}

func uniqueProtocolLogFilename(defaultFilename, serviceID, logID, owner string, used, defaults map[string]string) string {
	if !protocolLogFilenameTaken(defaultFilename, owner, used, defaults) {
		return defaultFilename
	}
	base := "protocol-" + serviceID + "-" + logID
	for suffix := 1; ; suffix++ {
		candidate := base + ".log"
		if suffix > 1 {
			candidate = fmt.Sprintf("%s-%d.log", base, suffix)
		}
		if !protocolLogFilenameTaken(candidate, owner, used, defaults) {
			return candidate
		}
	}
}

func protocolLogFilenameTaken(filename, owner string, used, defaults map[string]string) bool {
	if previous, exists := used[filename]; exists && previous != owner {
		return true
	}
	if reserved, exists := defaults[filename]; exists && reserved != owner {
		return true
	}
	return false
}

func (c *Config) validateSyslog(value *SyslogLog, defaults SyslogLog) {
	value.Address = strings.TrimSpace(value.Address)
	value.Transport = strings.ToLower(strings.TrimSpace(value.Transport))
	if value.Transport != "udp" && value.Transport != "tcp" && value.Transport != "tls" {
		c.warnf("invalid log.syslog.transport %q, using %q", value.Transport, defaults.Transport)
		value.Transport = defaults.Transport
	}
	if value.Enabled && !validSyslogAddress(value.Address, value.Transport) {
		c.warnf("invalid log.syslog.address %q, disabling syslog", value.Address)
		value.Enabled = false
	}
	value.AppName = strings.TrimSpace(value.AppName)
	if len(value.AppName) == 0 || len(value.AppName) > 48 || strings.ContainsAny(value.AppName, " \t\r\n") {
		c.warnf("invalid log.syslog.app_name, using %q", defaults.AppName)
		value.AppName = defaults.AppName
	}
	if !contains([]string{"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"}, value.Facility) {
		c.warnf("invalid log.syslog.facility %q, using %q", value.Facility, defaults.Facility)
		value.Facility = defaults.Facility
	}
	for _, field := range []*string{&value.TLSCAFile, &value.TLSClientCert, &value.TLSClientKey} {
		*field = strings.TrimSpace(*field)
		if *field != "" && (filepath.Base(*field) != *field || strings.ContainsAny(*field, `/\\`)) {
			c.warnf("invalid log.syslog TLS file name, clearing it")
			*field = ""
		}
	}
	if value.Transport == "tls" && (value.TLSClientCert == "") != (value.TLSClientKey == "") {
		c.warnf("log.syslog TLS client certificate and key must be configured together")
		value.TLSClientCert = defaults.TLSClientCert
		value.TLSClientKey = defaults.TLSClientKey
	}
}

func validSyslogAddress(address, transport string) bool {
	if strings.HasPrefix(address, "/") {
		return filepath.IsAbs(address) && transport != "tls" && !strings.ContainsAny(address, " \t\r\n")
	}
	if address == "" || strings.ContainsAny(address, " \t\r\n") {
		return false
	}
	if host, port, err := net.SplitHostPort(address); err == nil {
		portNumber, portErr := strconv.Atoi(port)
		return host != "" && portErr == nil && portNumber >= 1 && portNumber <= 65535
	}
	host := strings.Trim(address, "[]")
	return net.ParseIP(host) != nil || isPlausibleHostname(host)
}

// ValidateLogSettings validates and normalizes a candidate log settings tree
// without changing the live configuration.
func ValidateLogSettings(logs Logs) (Logs, error) {
	if logs.Protocol != nil {
		protocol := make(map[string]map[string]ProtocolLogFile, len(logs.Protocol))
		for serviceID, streams := range logs.Protocol {
			protocol[serviceID] = make(map[string]ProtocolLogFile, len(streams))
			for logID, file := range streams {
				protocol[serviceID][logID] = file
			}
		}
		logs.Protocol = protocol
	}
	candidate := &Config{Logs: logs}
	candidate.validateLogs(DefaultConfig())
	if len(candidate.warnings) > 0 {
		return logs, fmt.Errorf("%s", strings.Join(candidate.warnings, "; "))
	}
	return candidate.Logs, nil
}

// validateLogFile checks one log destination against its permitted
// format list.
func (c *Config) validateLogFile(f *LogFile, d LogFile, formats []string, name string) {
	if strings.TrimSpace(f.Filename) == "" {
		f.Filename = d.Filename
	}
	if strings.ContainsAny(f.Filename, `/\`) || (name == "log.audit" && !validAuditFilename(f.Filename)) {
		c.warnf("invalid %s.filename %q (path separators are not allowed), using %q", name, f.Filename, d.Filename)
		f.Filename = d.Filename
	}

	f.Format = strings.ToLower(strings.TrimSpace(f.Format))
	if !contains(formats, f.Format) {
		c.warnf("invalid %s.format %q, using %q", name, f.Format, d.Format)
		f.Format = d.Format
	}
	if !ValidRotate(f.Rotate) {
		c.warnf("invalid %s.rotate %q, using %q", name, f.Rotate, d.Rotate)
		f.Rotate = d.Rotate
	}
	if !ValidKeep(f.Keep) {
		c.warnf("invalid %s.keep %q, using %q", name, f.Keep, d.Keep)
		f.Keep = d.Keep
	}
}

// validateDatabase checks the driver, port, and pool settings.
func (c *Config) validateDatabase(def *Config) {
	db := &c.Server.Database
	d := def.Server.Database

	db.Type = NormalizeDatabaseDriver(db.Type)
	schemeDriver := databaseDriverForURL(db.URL)
	if nativeDriver, fields, native := parseNativeDatabaseString(db.URL); native {
		if db.Type != "" && db.Type != nativeDriver {
			c.warnf("server.database.url native form selects %q; ignoring server.database.driver", nativeDriver)
		}
		applyNativeDatabaseFields(db, nativeDriver, fields)
		schemeDriver = nativeDriver
	}
	invalidURL := schemeDriver == "invalid-url" || c.databaseEnvMissingDriver
	if invalidURL {
		c.warnf("invalid server.database.url; use the URL form or the driver's native form")
		db.Type = "invalid-url"
	} else if schemeDriver != "" && schemeDriver != db.Type {
		c.warnf("server.database.url scheme selects %q; ignoring server.database.driver", schemeDriver)
		db.Type = schemeDriver
	}
	if db.Type == "libsql" && strings.TrimSpace(db.SSLCA) != "" {
		c.warnf("server.database.ssl_ca is ignored by libSQL; install the private CA in the system trust store")
	}
	if !invalidURL {
		if db.Type == "" {
			db.Type = d.Type
		} else if !contains(validDatabaseTypes, db.Type) {
			c.warnf("invalid server.database.driver %q, using %q", db.Type, d.Type)
			db.Type = d.Type
		}
	}

	if db.Port < 0 || db.Port > 65535 {
		c.warnf("invalid server.database.port %d, ignoring it", db.Port)
		db.Port = 0
	}
	if db.MaxOpenConns < 1 {
		c.warnf("invalid server.database.max_open_conns %d, using %d", db.MaxOpenConns, d.MaxOpenConns)
		db.MaxOpenConns = d.MaxOpenConns
	}
	if db.MaxIdleConns < 1 {
		c.warnf("invalid server.database.max_idle_conns %d, using %d", db.MaxIdleConns, d.MaxIdleConns)
		db.MaxIdleConns = d.MaxIdleConns
	}
	if db.MaxIdleConns > db.MaxOpenConns {
		c.warnf("server.database.max_idle_conns exceeds max_open_conns, clamping to %d", db.MaxOpenConns)
		db.MaxIdleConns = db.MaxOpenConns
	}
	c.requirePositiveDuration(&db.ConnMaxLifetime, d.ConnMaxLifetime, "server.database.conn_max_lifetime")
	c.requirePositiveDuration(&db.ConnMaxIdleTime, d.ConnMaxIdleTime, "server.database.conn_max_idle_time")
}

// validateTrustedProxies drops entries that are neither an IP, a
// CIDR, nor a plausible DNS name. Private and loopback ranges are
// always trusted and never need to be listed.
func (c *Config) validateTrustedProxies() {
	in := c.Server.TrustedProxies.Additional
	out := make([]string, 0, len(in))
	for _, entry := range in {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if net.ParseIP(entry) != nil {
			out = append(out, entry)
			continue
		}
		if _, _, err := net.ParseCIDR(entry); err == nil {
			out = append(out, entry)
			continue
		}
		if isPlausibleHostname(entry) {
			out = append(out, entry)
			continue
		}
		c.warnf("invalid server.trusted_proxies.additional entry %q, dropping it", entry)
	}
	c.Server.TrustedProxies.Additional = out
}

// requirePositiveDuration replaces a non-positive duration with its
// default and records a warning.
func (c *Config) requirePositiveDuration(d *Duration, fallback Duration, name string) {
	if *d > 0 {
		return
	}
	c.warnf("invalid %s %s, using %s", name, d, fallback)
	*d = fallback
}

// NormalizeBaseURL canonicalizes a base URL prefix: an empty value
// becomes "/", a missing leading slash is added, and a trailing slash
// is removed so both "/myproject" and "/myproject/" behave the same.
func NormalizeBaseURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "/" {
		return "/"
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	raw = strings.TrimRight(raw, "/")
	if raw == "" {
		return "/"
	}
	return raw
}

// ValidRotate reports whether a rotation policy is one of the
// documented forms: a named period, a size such as "50MB", or a
// combined "period,size" pair.
func ValidRotate(policy string) bool {
	policy = strings.ToLower(strings.TrimSpace(policy))
	if policy == "" {
		return false
	}
	for _, part := range strings.Split(policy, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return false
		}
		if contains(validRotate, part) {
			continue
		}
		if n, err := ParseByteSize(part); err == nil && n > 0 {
			continue
		}
		return false
	}
	return true
}

// ValidKeep reports whether a retention policy is one of the
// documented forms: "none", "forever", a plain file count, or a
// count suffixed with d, w, or m.
func ValidKeep(policy string) bool {
	policy = strings.ToLower(strings.TrimSpace(policy))
	switch policy {
	case "":
		return false
	case "none", "forever":
		return true
	}
	head := policy
	switch policy[len(policy)-1] {
	case 'd', 'w', 'm':
		head = policy[:len(policy)-1]
	}
	if head == "" {
		return false
	}
	for _, r := range head {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// isPlausibleHostname reports whether a string could be a DNS name
// that the trusted-proxy resolver will look up at startup.
func isPlausibleHostname(s string) bool {
	if s == "" || len(s) > 253 || strings.HasPrefix(s, "-") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
			default:
				return false
			}
		}
	}
	return true
}

// contains reports whether the list holds the value.
func contains(list []string, value string) bool {
	for _, v := range list {
		if v == value {
			return true
		}
	}
	return false
}

// RandomUnusedPort selects a random free port in the 64000-64999
// range described in AI.md PART 5. If the whole range is occupied it
// falls back to a kernel-assigned ephemeral port so startup still
// succeeds.
func RandomUnusedPort() int {
	span := defaultPortRangeHigh - defaultPortRangeLow + 1
	for attempt := 0; attempt < span*2; attempt++ {
		port := defaultPortRangeLow + rand.Intn(span)
		if isPortFree(port) {
			return port
		}
	}
	if port, ok := ephemeralPort(); ok {
		return port
	}
	return defaultPortRangeLow
}

// isPortFree reports whether a TCP port can be bound right now.
func isPortFree(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

// ephemeralPort asks the kernel for any free port.
func ephemeralPort() (int, bool) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		return 0, false
	}
	defer func() { _ = ln.Close() }()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, false
	}
	return addr.Port, true
}

// EnsureEncryptionKey generates the server encryption key when it is
// missing, using the supplied generator. Config deliberately does not
// import the security package, so the caller passes
// security.GenerateEncryptionKey. It reports whether a key was
// created, which tells the caller to persist the config.
func EnsureEncryptionKey(c *Config, generate func() (string, error)) (bool, error) {
	if strings.TrimSpace(c.Server.Security.EncryptionKey) != "" {
		return false, nil
	}
	key, err := generate()
	if err != nil {
		return false, fmt.Errorf("config: generate encryption key: %w", err)
	}
	c.Server.Security.EncryptionKey = key
	if c.Server.Security.EncryptionKeyVersion < 1 {
		c.Server.Security.EncryptionKeyVersion = 1
	}
	return true, nil
}

// EnsureAgentSigningKey creates the Ed25519 key used for server-to-agent
// instruction signatures when no key has been configured or stored.
func EnsureAgentSigningKey(c *Config, generate func() (string, error)) (bool, error) {
	if strings.TrimSpace(c.Server.Agents.SigningKey) != "" {
		return false, nil
	}
	key, err := generate()
	if err != nil {
		return false, fmt.Errorf("config: generate agent signing key: %w", err)
	}
	c.Server.Agents.SigningKey = key
	return true, nil
}

// EnsureOperatorToken generates the built-in admin credential when it is
// missing. The caller supplies security.GenerateToken so config stays
// independent from the security package.
func EnsureOperatorToken(c *Config, generate func() (string, error)) (bool, error) {
	if strings.TrimSpace(c.Server.Token) != "" {
		return false, nil
	}
	token, err := generate()
	if err != nil {
		return false, fmt.Errorf("config: generate operator token: %w", err)
	}
	c.Server.Token = token
	return true, nil
}

// EnsureMetricsTokens creates each service credential independently. The
// caller supplies security.RandomString and adds the mtr_ prefix because
// metrics credentials are deliberately separate from admin/user/org tokens.
func EnsureMetricsTokens(c *Config, generate func() (string, error)) ([]string, error) {
	if c.Metrics.Prometheus.Token == "" {
		c.Metrics.Prometheus.Token = c.Server.Metrics.Auth.Tokens.Prometheus
	}
	if c.Metrics.Grafana.Token == "" {
		c.Metrics.Grafana.Token = c.Server.Metrics.Auth.Tokens.Grafana
	}
	if c.Metrics.Loki.Token.Pull == "" {
		c.Metrics.Loki.Token.Pull = c.Server.Metrics.Auth.Tokens.Loki
	}
	entries := []struct {
		name  string
		value *string
	}{
		{name: "metrics.prometheus.token", value: &c.Metrics.Prometheus.Token},
		{name: "metrics.grafana.token", value: &c.Metrics.Grafana.Token},
		{name: "metrics.loki.token.pull", value: &c.Metrics.Loki.Token.Pull},
	}
	var created []string
	for _, entry := range entries {
		if strings.TrimSpace(*entry.value) != "" {
			continue
		}
		value, err := generate()
		if err != nil {
			return nil, fmt.Errorf("config: generate %s: %w", entry.name, err)
		}
		*entry.value = value
		created = append(created, entry.name)
	}
	c.Metrics.Auth.Tokens = MetricsTokens{Prometheus: c.Metrics.Prometheus.Token, Grafana: c.Metrics.Grafana.Token, Loki: c.Metrics.Loki.Token.Pull}
	c.Server.Metrics.Auth = c.Metrics.Auth
	return created, nil
}

// EnsureContactWebhookSecrets creates an independent signing key for each
// configured webhook transport that does not already have one.
func EnsureContactWebhookSecrets(c *Config, generate func() (string, error)) ([]string, error) {
	var created []string
	for _, role := range contactRoles(&c.Server.Contact) {
		for transport := range role.role.Webhooks {
			if role.role.WebhookSecrets[transport] != "" {
				continue
			}
			secret, err := generate()
			if err != nil {
				return nil, fmt.Errorf("config: generate webhook secret for %s: %w", role.name, err)
			}
			if role.role.WebhookSecrets == nil {
				role.role.WebhookSecrets = make(map[string]string)
			}
			role.role.WebhookSecrets[transport] = secret
			created = append(created, "server.contact."+role.name+".webhooks."+transport+"_secret")
		}
	}
	return created, nil
}

// SessionSecure resolves the "auto" setting of server.session.secure
// into a concrete decision. Auto means the cookie is marked Secure
// whenever the request was served over TLS.
func (c *Config) SessionSecure(overTLS bool) bool {
	switch c.Server.Session.Secure {
	case "true":
		return true
	case "false":
		return false
	default:
		return overTLS
	}
}

// LogRotationInterval converts the time component of a rotation
// policy into a duration. It returns false when the policy rotates on
// size only or never rotates on a schedule.
func LogRotationInterval(policy string) (time.Duration, bool) {
	for _, part := range strings.Split(strings.ToLower(policy), ",") {
		switch strings.TrimSpace(part) {
		case "daily":
			return 24 * time.Hour, true
		case "weekly":
			return 7 * 24 * time.Hour, true
		case "monthly":
			return 30 * 24 * time.Hour, true
		case "yearly":
			return 365 * 24 * time.Hour, true
		}
	}
	return 0, false
}

// LogRotationSize converts the size component of a rotation policy
// into a byte count. It returns false when the policy rotates on a
// schedule only.
func LogRotationSize(policy string) (int64, bool) {
	for _, part := range strings.Split(strings.ToLower(policy), ",") {
		part = strings.TrimSpace(part)
		if part == "" || contains(validRotate, part) {
			continue
		}
		if n, err := ParseByteSize(part); err == nil && n > 0 {
			return n, true
		}
	}
	return 0, false
}
