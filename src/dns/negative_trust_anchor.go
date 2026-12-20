package dns

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

const dnssecNegativeTrustAnchorProbeTimeout = 10 * time.Second

// NegativeTrustAnchor is an explicit, short-lived DNSSEC validation exception.
type NegativeTrustAnchor struct {
	Zone      string
	Reason    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// SetNegativeTrustAnchors atomically replaces the active exception list and
// returns zones whose cache entries must be invalidated.
func (r *IterativeResolver) SetNegativeTrustAnchors(values []NegativeTrustAnchor) ([]string, error) {
	if r == nil || len(values) > 256 {
		return nil, fmt.Errorf("invalid DNS negative trust anchor list")
	}
	now := time.Now().UTC()
	seen := make(map[string]struct{}, len(values))
	canonical := make([]NegativeTrustAnchor, 0, len(values))
	for _, value := range values {
		zone := mdns.CanonicalName(strings.TrimSpace(value.Zone))
		_, validName := mdns.IsDomainName(zone)
		reason := strings.TrimSpace(value.Reason)
		if zone == "." || strings.Contains(zone, "*") || len(zone) > 254 || !validName || len([]rune(reason)) < 10 || len([]rune(reason)) > 500 ||
			strings.ContainsAny(reason, "\r\n|") || value.CreatedAt.IsZero() || value.ExpiresAt.IsZero() ||
			value.CreatedAt.After(now) || !value.ExpiresAt.After(value.CreatedAt) ||
			value.ExpiresAt.Sub(value.CreatedAt) > 7*24*time.Hour {
			return nil, fmt.Errorf("invalid DNS negative trust anchor")
		}
		if _, exists := seen[zone]; exists {
			return nil, fmt.Errorf("duplicate DNS negative trust anchor zone")
		}
		seen[zone] = struct{}{}
		value.Zone, value.Reason = zone, reason
		value.CreatedAt, value.ExpiresAt = value.CreatedAt.UTC(), value.ExpiresAt.UTC()
		canonical = append(canonical, value)
	}
	r.negativeTrustMu.Lock()
	defer r.negativeTrustMu.Unlock()
	oldByZone := make(map[string]NegativeTrustAnchor, len(r.negativeTrust))
	for _, value := range r.negativeTrust {
		oldByZone[value.Zone] = value
	}
	newByZone := make(map[string]NegativeTrustAnchor, len(canonical))
	for _, value := range canonical {
		newByZone[value.Zone] = value
	}
	changed := make(map[string]struct{})
	for zone, old := range oldByZone {
		if updated, ok := newByZone[zone]; !ok || updated != old {
			changed[zone] = struct{}{}
		}
	}
	for zone, updated := range newByZone {
		if old, ok := oldByZone[zone]; !ok || old != updated {
			changed[zone] = struct{}{}
		}
	}
	r.negativeTrust = canonical
	zones := make([]string, 0, len(changed))
	for zone := range changed {
		zones = append(zones, zone)
	}
	sort.Strings(zones)
	return zones, nil
}

// NegativeTrustAnchors returns a copy of the configured exception list.
func (r *IterativeResolver) NegativeTrustAnchors() []NegativeTrustAnchor {
	if r == nil {
		return nil
	}
	r.negativeTrustMu.RLock()
	defer r.negativeTrustMu.RUnlock()
	return append([]NegativeTrustAnchor(nil), r.negativeTrust...)
}

func (r *IterativeResolver) dnssecValidationExcept(name string, now time.Time, ignoreNegative bool) bool {
	if recursiveDNSSECValidationExcept(name) {
		return true
	}
	if r == nil || ignoreNegative {
		return false
	}
	canonical := mdns.CanonicalName(strings.TrimSpace(name))
	r.negativeTrustMu.RLock()
	defer r.negativeTrustMu.RUnlock()
	for _, anchor := range r.negativeTrust {
		if now.Before(anchor.ExpiresAt) && (canonical == anchor.Zone || mdns.IsSubDomain(anchor.Zone, canonical)) {
			return true
		}
	}
	return false
}

// RecursiveCacheAllowed keeps unchecked responses from an active NTA out of
// both fresh and stale cache paths, including at the instant the NTA expires.
func (r *IterativeResolver) RecursiveCacheAllowed(request *mdns.Msg) bool {
	if request == nil || len(request.Question) != 1 {
		return true
	}
	name := mdns.CanonicalName(strings.TrimSpace(request.Question[0].Name))
	now := time.Now().UTC()
	r.negativeTrustMu.RLock()
	defer r.negativeTrustMu.RUnlock()
	for _, anchor := range r.negativeTrust {
		if now.Before(anchor.ExpiresAt) && (name == anchor.Zone || mdns.IsSubDomain(anchor.Zone, name)) {
			return false
		}
	}
	return true
}

// RevalidateNegativeTrustAnchors removes expired exceptions and exceptions
// whose zone SOA now validates securely. RFC 7646 recommends this periodic
// check and automatic expiry; callers must invalidate cached answers for the
// returned zones.
func (r *IterativeResolver) RevalidateNegativeTrustAnchors(parent context.Context) []string {
	if r == nil {
		return nil
	}
	if parent == nil {
		parent = context.Background()
	}
	now := time.Now().UTC()
	anchors := r.NegativeTrustAnchors()
	removed := make(map[string]struct{})
	for _, anchor := range anchors {
		if !now.Before(anchor.ExpiresAt) {
			if r.removeNegativeTrustAnchor(anchor) {
				removed[anchor.Zone] = struct{}{}
			}
			continue
		}
		ctx, cancel := context.WithTimeout(parent, dnssecNegativeTrustAnchorProbeTimeout)
		request := new(mdns.Msg)
		request.SetQuestion(anchor.Zone, mdns.TypeSOA)
		request.RecursionDesired = true
		request.SetEdns0(1232, true)
		response, err := r.resolveMsg(ctx, request, true)
		cancel()
		if err == nil && validNTARecoverySOAResponse(anchor.Zone, response) && r.removeNegativeTrustAnchor(anchor) {
			removed[anchor.Zone] = struct{}{}
		}
		if parent.Err() != nil {
			break
		}
	}
	zones := make([]string, 0, len(removed))
	for zone := range removed {
		zones = append(zones, zone)
	}
	sort.Strings(zones)
	return zones
}

func validNTARecoverySOAResponse(zone string, response *mdns.Msg) bool {
	if response == nil || !response.Response || response.Rcode != mdns.RcodeSuccess || !response.AuthenticatedData || len(response.Question) != 1 {
		return false
	}
	question := response.Question[0]
	if mdns.CanonicalName(question.Name) != zone || question.Qtype != mdns.TypeSOA || question.Qclass != mdns.ClassINET {
		return false
	}
	for _, record := range response.Answer {
		if _, ok := record.(*mdns.SOA); ok && mdns.CanonicalName(record.Header().Name) == zone {
			return true
		}
	}
	return false
}

func (r *IterativeResolver) removeNegativeTrustAnchor(expected NegativeTrustAnchor) bool {
	r.negativeTrustMu.Lock()
	defer r.negativeTrustMu.Unlock()
	for index, current := range r.negativeTrust {
		if current == expected {
			r.negativeTrust = append(r.negativeTrust[:index], r.negativeTrust[index+1:]...)
			return true
		}
	}
	return false
}
