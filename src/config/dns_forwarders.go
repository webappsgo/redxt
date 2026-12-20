package config

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/ameshkov/dnsstamps"
)

// DNSForwarderProfile describes transports available in the first-party
// upstream catalog.
type DNSForwarderProfile struct {
	ID         string
	Name       string
	Transports map[string]string
}

// DNSForwarderChoice is a setup-form value and its human-readable catalog label.
type DNSForwarderChoice struct {
	Value string
	Label string
}

var dnsForwarderProfiles = []DNSForwarderProfile{
	{ID: "cloudflare-standard", Name: "Cloudflare", Transports: map[string]string{
		"udp": "udp://1.1.1.1:53", "tcp": "tcp://1.1.1.1:53", "tls": "tls://1.1.1.1:853", "https": "https://cloudflare-dns.com/dns-query",
	}},
	{ID: "cloudflare-malware", Name: "Cloudflare Malware", Transports: map[string]string{
		"udp": "udp://1.1.1.2:53", "tcp": "tcp://1.1.1.2:53", "tls": "tls://1.1.1.2:853", "https": "https://security.cloudflare-dns.com/dns-query",
	}},
	{ID: "cloudflare-family", Name: "Cloudflare Family", Transports: map[string]string{
		"udp": "udp://1.1.1.3:53", "tcp": "tcp://1.1.1.3:53", "tls": "tls://1.1.1.3:853", "https": "https://family.cloudflare-dns.com/dns-query",
	}},
	{ID: "google", Name: "Google", Transports: map[string]string{
		"udp": "udp://8.8.8.8:53", "tcp": "tcp://8.8.8.8:53", "tls": "tls://dns.google:853", "https": "https://dns.google/dns-query",
	}},
	{ID: "quad9-filtered", Name: "Quad9 Filtered", Transports: map[string]string{
		"udp": "udp://9.9.9.9:53", "tcp": "tcp://9.9.9.9:53", "tls": "tls://dns.quad9.net:853", "https": "https://dns.quad9.net/dns-query",
	}},
	{ID: "quad9-unfiltered", Name: "Quad9 Unfiltered", Transports: map[string]string{
		"udp": "udp://9.9.9.10:53", "tcp": "tcp://9.9.9.10:53", "tls": "tls://dns10.quad9.net:853", "https": "https://dns10.quad9.net/dns-query",
	}},
	{ID: "opendns-standard", Name: "OpenDNS", Transports: map[string]string{
		"udp": "udp://208.67.222.222:53", "tcp": "tcp://208.67.222.222:53",
	}},
	{ID: "opendns-familyshield", Name: "OpenDNS FamilyShield", Transports: map[string]string{
		"udp": "udp://208.67.222.123:53", "tcp": "tcp://208.67.222.123:53",
	}},
	{ID: "adguard-standard", Name: "AdGuard DNS", Transports: map[string]string{
		"udp": "udp://94.140.14.14:53", "tcp": "tcp://94.140.14.14:53", "tls": "tls://dns.adguard-dns.com:853", "https": "https://dns.adguard-dns.com/dns-query",
	}},
	{ID: "adguard-family", Name: "AdGuard Family", Transports: map[string]string{
		"udp": "udp://94.140.14.15:53", "tcp": "tcp://94.140.14.15:53", "tls": "tls://family.adguard-dns.com:853", "https": "https://family.adguard-dns.com/dns-query",
	}},
	{ID: "dns0-eu", Name: "dns0.eu", Transports: map[string]string{
		"udp": "udp://193.110.81.0:53", "tcp": "tcp://193.110.81.0:53", "tls": "tls://zero.dns0.eu:853", "https": "https://zero.dns0.eu/",
	}},
	{ID: "mullvad", Name: "Mullvad DNS", Transports: map[string]string{
		"udp": "udp://194.242.2.2:53", "tcp": "tcp://194.242.2.2:53", "tls": "tls://dns.mullvad.net:853", "https": "https://dns.mullvad.net/dns-query",
	}},
}

// DNSForwarderProfiles returns a copy of the built-in upstream catalog.
func DNSForwarderProfiles() []DNSForwarderProfile {
	profiles := make([]DNSForwarderProfile, 0, len(dnsForwarderProfiles))
	for _, profile := range dnsForwarderProfiles {
		transports := make(map[string]string, len(profile.Transports))
		for transport, endpoint := range profile.Transports {
			transports[transport] = endpoint
		}
		profiles = append(profiles, DNSForwarderProfile{ID: profile.ID, Name: profile.Name, Transports: transports})
	}
	return profiles
}

// DNSForwarderChoices returns every catalog profile/transport combination and
// the supported custom transport choices for the setup wizard.
func DNSForwarderChoices() []DNSForwarderChoice {
	choices := make([]DNSForwarderChoice, 0)
	for _, profile := range dnsForwarderProfiles {
		for _, transport := range []string{"udp", "tcp", "tls", "https", "quic", "dnscrypt"} {
			if _, ok := profile.Transports[transport]; !ok {
				continue
			}
			choices = append(choices, DNSForwarderChoice{
				Value: profile.ID + "|" + transport,
				Label: profile.Name + " (" + strings.ToUpper(transport) + ")",
			})
		}
	}
	for _, transport := range []string{"udp", "tcp", "tls", "https", "quic", "dnscrypt"} {
		choices = append(choices, DNSForwarderChoice{
			Value: "custom|" + transport,
			Label: "Custom (" + strings.ToUpper(transport) + ")",
		})
	}
	return choices
}

// ParseDNSForwarderChoice parses a setup-form catalog selection.
func ParseDNSForwarderChoice(value, endpoint string) (DNSForwarder, error) {
	profile, transport, found := strings.Cut(strings.TrimSpace(value), "|")
	if !found || strings.TrimSpace(profile) == "" || strings.TrimSpace(transport) == "" || strings.Contains(transport, "|") {
		return DNSForwarder{}, fmt.Errorf("invalid DNS forwarder selection")
	}
	forwarder := DNSForwarder{Profile: strings.ToLower(strings.TrimSpace(profile)),
		Transport: strings.ToLower(strings.TrimSpace(transport)), Endpoint: strings.TrimSpace(endpoint)}
	if forwarder.Profile != "custom" {
		forwarder.Endpoint = ""
	}
	if _, err := ResolveDNSForwarderEndpoint(forwarder); err != nil {
		return DNSForwarder{}, err
	}
	return forwarder, nil
}

// ValidateDNSForwarderPair validates both choices and enforces that they differ.
func ValidateDNSForwarderPair(pair DNSForwarderPair, defaults DNSForwarderPair) (DNSForwarderPair, error) {
	return validateDNSForwarderPair(pair, defaults)
}

// ResolveDNSForwarderEndpoint expands a catalog choice or validates a custom
// endpoint before it is handed to a transport implementation.
func ResolveDNSForwarderEndpoint(forwarder DNSForwarder) (string, error) {
	profileID := strings.ToLower(strings.TrimSpace(forwarder.Profile))
	transport := strings.ToLower(strings.TrimSpace(forwarder.Transport))
	if profileID == "custom" {
		if strings.TrimSpace(forwarder.Endpoint) == "" {
			return "", fmt.Errorf("custom DNS forwarder endpoint is required")
		}
		if err := validateCustomDNSForwarderEndpoint(transport, forwarder.Endpoint); err != nil {
			return "", err
		}
		return strings.TrimSpace(forwarder.Endpoint), nil
	}
	if strings.TrimSpace(forwarder.Endpoint) != "" {
		return "", fmt.Errorf("built-in DNS forwarders cannot override catalog endpoints")
	}
	for _, profile := range dnsForwarderProfiles {
		if profile.ID != profileID {
			continue
		}
		endpoint, ok := profile.Transports[transport]
		if !ok {
			return "", fmt.Errorf("transport %q is unavailable for DNS forwarder %q", transport, profileID)
		}
		return endpoint, nil
	}
	return "", fmt.Errorf("unknown DNS forwarder profile %q", profileID)
}

func validateCustomDNSForwarderEndpoint(transport, raw string) error {
	allowed := map[string]bool{"udp": true, "tcp": true, "tls": true, "https": true, "quic": true, "dnscrypt": true}
	if !allowed[transport] {
		return fmt.Errorf("unsupported DNS forwarder transport %q", transport)
	}
	if transport == "dnscrypt" {
		stamp, err := dnsstamps.NewServerStampFromString(strings.TrimSpace(raw))
		if err != nil || stamp.Proto != dnsstamps.StampProtoTypeDNSCrypt || len(stamp.ServerPk) != 32 ||
			stamp.ServerAddrStr == "" || stamp.ProviderName == "" {
			return fmt.Errorf("DNSCrypt forwarder endpoint must be a DNSCrypt sdns:// stamp")
		}
		return nil
	}
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != transport || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("DNS forwarder endpoint must be a valid %s URL", transport)
	}
	if transport == "https" && parsed.Path == "" {
		return fmt.Errorf("DNS-over-HTTPS endpoint path is required")
	}
	if parsed.Port() != "" {
		port, err := strconv.Atoi(parsed.Port())
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("DNS forwarder endpoint has an invalid port")
		}
	}
	return nil
}

func validateDNSForwarderPair(pair DNSForwarderPair, def DNSForwarderPair) (DNSForwarderPair, error) {
	pair.Primary = normalizeDNSForwarder(pair.Primary)
	pair.Secondary = normalizeDNSForwarder(pair.Secondary)
	primary, err := ResolveDNSForwarderEndpoint(pair.Primary)
	if err != nil {
		return def, fmt.Errorf("primary: %w", err)
	}
	secondary, err := ResolveDNSForwarderEndpoint(pair.Secondary)
	if err != nil {
		return def, fmt.Errorf("secondary: %w", err)
	}
	if forwarderIdentity(pair.Primary, primary) == forwarderIdentity(pair.Secondary, secondary) {
		return def, fmt.Errorf("primary and secondary DNS forwarders must differ")
	}
	return pair, nil
}

func normalizeDNSForwarder(forwarder DNSForwarder) DNSForwarder {
	forwarder.Profile = strings.ToLower(strings.TrimSpace(forwarder.Profile))
	forwarder.Transport = strings.ToLower(strings.TrimSpace(forwarder.Transport))
	forwarder.Endpoint = strings.TrimSpace(forwarder.Endpoint)
	if forwarder.Profile != "custom" {
		forwarder.Endpoint = ""
	}
	return forwarder
}

func forwarderIdentity(forwarder DNSForwarder, endpoint string) string {
	if strings.EqualFold(strings.TrimSpace(forwarder.Profile), "custom") {
		parsed, err := url.Parse(strings.TrimSpace(endpoint))
		if err == nil {
			parsed.Host = strings.ToLower(parsed.Host)
			return "custom|" + parsed.String()
		}
	}
	return strings.ToLower(strings.TrimSpace(forwarder.Profile))
}
