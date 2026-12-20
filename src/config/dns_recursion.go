package config

import (
	"fmt"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	maxDNSNegativeTrustAnchors        = 256
	maxDNSNegativeTrustAnchorLifetime = 7 * 24 * time.Hour
)

// ValidateDNSNegativeTrustAnchors canonicalizes and validates explicit
// DNSSEC exceptions. Their configured lifetime may not exceed RFC 7646's
// recommended one-week maximum.
func ValidateDNSNegativeTrustAnchors(values []DNSNegativeTrustAnchor, now time.Time) ([]DNSNegativeTrustAnchor, error) {
	if len(values) > maxDNSNegativeTrustAnchors {
		return nil, fmt.Errorf("too many DNS negative trust anchors")
	}
	seen := make(map[string]struct{}, len(values))
	canonical := make([]DNSNegativeTrustAnchor, 0, len(values))
	for _, value := range values {
		zone := mdns.CanonicalName(strings.TrimSpace(value.Zone))
		_, validName := mdns.IsDomainName(zone)
		if zone == "." || strings.Contains(zone, "*") || len(zone) > 254 || !validName {
			return nil, fmt.Errorf("invalid DNS negative trust anchor zone")
		}
		if _, exists := seen[zone]; exists {
			return nil, fmt.Errorf("duplicate DNS negative trust anchor zone")
		}
		seen[zone] = struct{}{}
		reason := strings.TrimSpace(value.Reason)
		if len([]rune(reason)) < 10 || len([]rune(reason)) > 500 || strings.ContainsAny(reason, "\r\n|") {
			return nil, fmt.Errorf("invalid DNS negative trust anchor reason")
		}
		createdAt, err := time.Parse(time.RFC3339, strings.TrimSpace(value.CreatedAt))
		if err != nil {
			return nil, fmt.Errorf("invalid DNS negative trust anchor creation time")
		}
		expiresAt, err := time.Parse(time.RFC3339, strings.TrimSpace(value.ExpiresAt))
		if err != nil || !expiresAt.After(createdAt) || expiresAt.Sub(createdAt) > maxDNSNegativeTrustAnchorLifetime {
			return nil, fmt.Errorf("invalid DNS negative trust anchor expiry")
		}
		if createdAt.After(now) {
			return nil, fmt.Errorf("DNS negative trust anchor creation time is in the future")
		}
		canonical = append(canonical, DNSNegativeTrustAnchor{Zone: zone, Reason: reason,
			CreatedAt: createdAt.UTC().Format(time.RFC3339), ExpiresAt: expiresAt.UTC().Format(time.RFC3339)})
	}
	return canonical, nil
}
