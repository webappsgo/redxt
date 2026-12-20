package startup

import (
	"context"
	"fmt"
	"slices"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/logging"
)

func (s *Server) checkDNSSECNegativeTrustAnchors(ctx context.Context) error {
	if s == nil || s.DNSResolver == nil || s.Config == nil {
		return nil
	}
	removed := s.DNSResolver.RevalidateNegativeTrustAnchors(ctx)
	remaining := s.DNSResolver.NegativeTrustAnchors()
	remainingZones := make(map[string]struct{}, len(remaining))
	for _, anchor := range remaining {
		remainingZones[anchor.Zone] = struct{}{}
	}
	configured := s.Config.DNS.Recursion.NegativeTrustAnchors
	updated := make([]config.DNSNegativeTrustAnchor, 0, len(configured))
	changed := false
	for _, anchor := range configured {
		if _, exists := remainingZones[anchor.Zone]; !exists {
			changed = true
			if !slices.Contains(removed, anchor.Zone) {
				removed = append(removed, anchor.Zone)
			}
			continue
		}
		updated = append(updated, anchor)
	}
	if !changed {
		return nil
	}
	if len(updated) == 0 {
		updated = nil
	}
	slices.Sort(removed)
	if s.DNSQuery != nil {
		s.DNSQuery.InvalidateRecursiveCacheZones(removed)
	}
	previous := s.Config.DNS.Recursion.NegativeTrustAnchors
	s.Config.DNS.Recursion.NegativeTrustAnchors = updated
	if err := s.Config.Save(); err != nil {
		s.Config.DNS.Recursion.NegativeTrustAnchors = previous
		return fmt.Errorf("persist expired or recovered DNSSEC negative trust anchors: %w", err)
	}
	if s.Log != nil {
		s.Log.Audit(logging.AuditEntry{
			Event: "dnssec.negative_trust_anchor.removed", Category: logging.CategorySecurity,
			Severity: logging.SeverityInfo, Actor: logging.AuditActor{Type: logging.ActorSystem, ID: "dnssec_integrity"},
			Details: map[string]any{"zones": removed, "cause": "expired_or_secure_revalidation"}, Result: logging.ResultSuccess,
		})
		s.Log.Infof("Removed expired or recovered DNSSEC negative trust anchors: %v", removed)
	}
	return nil
}
