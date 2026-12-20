package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/server/store"
)

type orgDHCPDNSUpdatePolicy struct {
	Enabled         *bool   `json:"enabled"`
	ForwardZoneID   *int64  `json:"forward_zone_id"`
	ReverseZoneID   *int64  `json:"reverse_zone_id"`
	DomainSuffix    *string `json:"domain_suffix"`
	TTL             *uint32 `json:"ttl"`
	UpdateForward   *bool   `json:"update_forward"`
	UpdateReverse   *bool   `json:"update_reverse"`
	RemoveOnRelease *bool   `json:"remove_on_release"`
}

type normalizedOrgDHCPDNSUpdatePolicy struct {
	Enabled         bool   `json:"enabled"`
	ForwardZoneID   int64  `json:"forward_zone_id,omitempty"`
	ReverseZoneID   *int64 `json:"reverse_zone_id,omitempty"`
	DomainSuffix    string `json:"domain_suffix,omitempty"`
	TTL             uint32 `json:"ttl,omitempty"`
	UpdateForward   bool   `json:"update_forward"`
	UpdateReverse   bool   `json:"update_reverse"`
	RemoveOnRelease bool   `json:"remove_on_release"`
}

func (s *Service) validateOrgDHCPScopeDNSUpdatePolicy(ctx context.Context, item *store.OrgDHCPScope) error {
	var policy orgDHCPDNSUpdatePolicy
	decoder := json.NewDecoder(bytes.NewReader(item.DNSUpdatePolicy))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		return validationError("dns_update_policy contains an unknown key or invalid value")
	}
	if policy.Enabled == nil && len(bytes.TrimSpace(item.DNSUpdatePolicy)) > 2 {
		return validationError("dns_update_policy.enabled is required when policy fields are set")
	}
	if policy.TTL != nil && (*policy.TTL < 60 || *policy.TTL > 86400) {
		return validationError("dns_update_policy.ttl must be between 60 and 86400 seconds")
	}
	if policy.ForwardZoneID != nil && *policy.ForwardZoneID < 1 || policy.ReverseZoneID != nil && *policy.ReverseZoneID < 1 {
		return validationError("dns_update_policy zone IDs must be positive")
	}
	enabled := policy.Enabled != nil && *policy.Enabled
	if enabled && policy.ForwardZoneID == nil {
		return validationError("enabled dns_update_policy requires forward_zone_id")
	}
	updateForward := policy.UpdateForward == nil || *policy.UpdateForward
	updateReverse := policy.ReverseZoneID != nil
	if policy.UpdateReverse != nil {
		updateReverse = *policy.UpdateReverse
	}
	if enabled && !updateForward && !updateReverse {
		return validationError("enabled dns_update_policy must update forward or reverse records")
	}
	if enabled && updateReverse && policy.ReverseZoneID == nil {
		return validationError("reverse updates require reverse_zone_id")
	}
	if policy.DomainSuffix != nil {
		name := strings.ToLower(strings.TrimSpace(*policy.DomainSuffix))
		if name != *policy.DomainSuffix || !strings.HasSuffix(name, ".") {
			return validationError("dns_update_policy.domain_suffix must be a canonical absolute DNS name")
		}
		if _, valid := dns.IsDomainName(name); !valid {
			return validationError("dns_update_policy.domain_suffix is invalid")
		}
		policy.DomainSuffix = &name
	}
	var forwardName string
	if policy.ForwardZoneID != nil {
		var err error
		forwardName, err = s.validateOrgDHCPUpdateZone(ctx, item.OrgID, *policy.ForwardZoneID)
		if err != nil {
			return err
		}
	}
	if policy.ReverseZoneID != nil {
		if _, err := s.validateOrgDHCPUpdateZone(ctx, item.OrgID, *policy.ReverseZoneID); err != nil {
			return err
		}
	}
	suffix := forwardName
	if policy.DomainSuffix != nil {
		suffix = *policy.DomainSuffix
	}
	if enabled && suffix != forwardName && !dns.IsSubDomain(forwardName, suffix) {
		return validationError("dns_update_policy.domain_suffix must be within the forward zone")
	}
	if policy.Enabled == nil && policy.ForwardZoneID == nil && policy.ReverseZoneID == nil && policy.DomainSuffix == nil && policy.TTL == nil &&
		policy.UpdateForward == nil && policy.UpdateReverse == nil && policy.RemoveOnRelease == nil {
		item.DNSUpdatePolicy = json.RawMessage(`{}`)
		return nil
	}
	ttl := uint32(300)
	if policy.TTL != nil {
		ttl = *policy.TTL
	}
	if policy.DomainSuffix == nil && enabled {
		policy.DomainSuffix = &forwardName
	}
	normalized := normalizedOrgDHCPDNSUpdatePolicy{
		Enabled: enabled, ForwardZoneID: valueOrZero(policy.ForwardZoneID), ReverseZoneID: cloneInt64(policy.ReverseZoneID),
		DomainSuffix: valueOrEmpty(policy.DomainSuffix), TTL: ttl,
		UpdateForward: updateForward, UpdateReverse: updateReverse,
		RemoveOnRelease: policy.RemoveOnRelease == nil || *policy.RemoveOnRelease,
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return fmt.Errorf("service: encode DHCP DNS update policy: %w", err)
	}
	item.DNSUpdatePolicy = encoded
	return nil
}

func (s *Service) validateOrgDHCPUpdateZone(ctx context.Context, orgID, zoneID int64) (string, error) {
	zone, err := s.store.ZoneByID(ctx, orgID, zoneID)
	if err != nil || zone.Kind != "primary" || zone.Status != "active" {
		return "", validationError("dns_update_policy zones must be active primary zones owned by the organization")
	}
	return strings.ToLower(dns.Fqdn(zone.Name)), nil
}

func valueOrZero(value *int64) int64 {
	if value == nil {
		return 0
	}
	return *value
}

func valueOrEmpty(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
