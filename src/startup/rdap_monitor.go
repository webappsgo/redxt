package startup

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/redxt/src/rdapclient"
	"github.com/webappsgo/redxt/src/server/store"
)

const rdapExpiryAlertWindow = 30 * 24 * time.Hour
const rdapDomainLookupTimeout = 20 * time.Second

func (s *Server) checkDNSSECIntegrity(ctx context.Context) error {
	return errors.Join(s.checkDNSSECZSKRollovers(ctx), s.checkDNSSECParents(ctx), s.checkRDAPExpiry(ctx), s.checkDNSSECNegativeTrustAnchors(ctx))
}

func (s *Server) checkDNSSECZSKRollovers(ctx context.Context) error {
	if s.UsersDB == nil {
		return nil
	}
	changed, err := store.New(s.UsersDB).AdvanceDNSSECZSKRollovers(ctx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("advance DNSSEC ZSK rollovers: %w", err)
	}
	if changed > 0 && s.Log != nil {
		s.Log.Infof("advanced %d DNSSEC ZSK rollover state(s)", changed)
	}
	return nil
}

func (s *Server) checkRDAPExpiry(parent context.Context) error {
	if s.UsersDB == nil {
		return nil
	}
	zoneStore := store.New(s.UsersDB)
	zones, err := zoneStore.ListDomainExpiryMonitorZones(parent)
	if err != nil {
		return err
	}
	checked := make(map[string]struct{})
	for _, zone := range zones {
		if err := parent.Err(); err != nil {
			return err
		}
		registeredDomain, err := rdapclient.RegistrableDomain(zone.Name)
		if err != nil {
			return fmt.Errorf("resolve RDAP domain for %s: %w", zone.Name, err)
		}
		key := fmt.Sprintf("%d:%s", zone.OrgID, registeredDomain)
		if _, exists := checked[key]; exists {
			continue
		}
		checked[key] = struct{}{}
		if !rdapclient.HasICANNSuffix(registeredDomain) {
			continue
		}
		due, err := zoneStore.RDAPCheckDue(parent, zone.OrgID, registeredDomain, time.Now().UTC(), 24*time.Hour)
		if err != nil {
			return fmt.Errorf("check RDAP schedule for %s: %w", registeredDomain, err)
		}
		if !due {
			continue
		}
		ctx, cancel := context.WithTimeout(parent, rdapDomainLookupTimeout)
		expiresAt, lookupErr := rdapclient.DomainExpiry(ctx, zone.Name)
		cancel()
		if errors.Is(lookupErr, rdapclient.ErrNoRegistry) {
			if !rdapclient.HasICANNSuffix(registeredDomain) {
				continue
			}
		}
		if lookupErr != nil {
			alert, recordErr := zoneStore.RecordRDAPFailure(parent, zone.OrgID, registeredDomain, lookupErr.Error(), time.Now().UTC())
			if recordErr != nil {
				return fmt.Errorf("record RDAP monitoring gap for %s: %w", registeredDomain, recordErr)
			}
			if alert {
				if notifier, ok := s.adminNotifier.(dnssecSecurityNotifier); ok {
					notifier.NotifySecurityAlert(parent, "rdap_monitoring_gap", map[string]any{
						"domain": registeredDomain,
						"error":  lookupErr.Error(),
					})
				}
			}
			continue
		}
		alert, recordErr := zoneStore.RecordRDAPExpiry(parent, zone.OrgID, registeredDomain, expiresAt, time.Now().UTC(), rdapExpiryAlertWindow)
		if recordErr != nil {
			return fmt.Errorf("record RDAP expiry for %s: %w", registeredDomain, recordErr)
		}
		if alert {
			if notifier, ok := s.adminNotifier.(dnssecSecurityNotifier); ok {
				notifier.NotifySecurityAlert(parent, "domain_expiring", map[string]any{
					"domain":       registeredDomain,
					"expires_at":   expiresAt.UTC().Format(time.RFC3339),
					"alert_window": rdapExpiryAlertWindow.String(),
				})
			}
		}
	}
	return nil
}
