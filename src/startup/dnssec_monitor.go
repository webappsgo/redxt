package startup

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

const dnssecParentLookupTimeout = 10 * time.Second
const dnssecSignatureAlertWindow = 6 * time.Hour

type dnssecSecurityNotifier interface {
	NotifySecurityAlert(context.Context, string, map[string]any)
}

func (s *Server) checkDNSSECParents(parent context.Context) error {
	if s.UsersDB == nil {
		return nil
	}
	zoneStore := store.New(s.UsersDB)
	zones, err := zoneStore.ListDNSSECMonitorZones(parent)
	if err != nil {
		return err
	}
	var failures []string
	for _, zone := range zones {
		if err := parent.Err(); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(parent, dnssecParentLookupTimeout)
		keys, err := zoneStore.DNSSECKeysByZone(ctx, zone.ID)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", zone.Name, err))
			cancel()
			continue
		}
		signatureExpiry, err := queryZoneSOARRSIGExpiry(ctx, zone.Name)
		if err != nil {
			_ = zoneStore.RecordDNSSECSignatureFailure(ctx, zone.OrgID, zone.Name, err.Error(), time.Now().UTC())
			failures = append(failures, fmt.Sprintf("%s RRSIG: %v", zone.Name, err))
		} else {
			alert, checkErr := zoneStore.RecordDNSSECSignatureExpiry(ctx, zone.OrgID, zone.Name, signatureExpiry, time.Now().UTC(), dnssecSignatureAlertWindow)
			if checkErr != nil {
				failures = append(failures, fmt.Sprintf("%s RRSIG state: %v", zone.Name, checkErr))
			} else if alert {
				if notifier, ok := s.adminNotifier.(dnssecSecurityNotifier); ok {
					notifier.NotifySecurityAlert(ctx, "dnssec_rrsig_expiring", map[string]any{
						"domain":       zone.Name,
						"expires_at":   signatureExpiry.UTC().Format(time.RFC3339),
						"alert_window": dnssecSignatureAlertWindow.String(),
					})
				}
			}
		}
		observed, err := queryParentDS(ctx, zone.Name)
		if err != nil {
			_ = zoneStore.RecordDNSSECParentCheckFailure(ctx, zone.OrgID, zone.Name, err.Error(), time.Now().UTC())
			failures = append(failures, fmt.Sprintf("%s: %v", zone.Name, err))
			cancel()
			continue
		}
		advanced, rolloverErr := zoneStore.AdvanceDNSSECKSKRollovers(ctx, zone.ID, parentDSReferencedKeyIDs(zone.Name, keys, observed), time.Now().UTC())
		if rolloverErr != nil {
			failures = append(failures, fmt.Sprintf("%s KSK/CSK rollover: %v", zone.Name, rolloverErr))
		} else if advanced > 0 && s.Log != nil {
			s.Log.Infof("advanced %d DNSSEC KSK/CSK rollover state(s) for %s", advanced, zone.Name)
		}
		matches := parentDSMatches(zone.Name, keys, observed)
		alert, err := zoneStore.RecordDNSSECParentCheck(ctx, zone.OrgID, zone.Name, matches, time.Now().UTC())
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", zone.Name, err))
			cancel()
			continue
		}
		if alert {
			if notifier, ok := s.adminNotifier.(dnssecSecurityNotifier); ok {
				notifier.NotifySecurityAlert(ctx, "dnssec_parent_ds_mismatch", map[string]any{
					"domain":      zone.Name,
					"observed_ds": parentDSStrings(observed),
				})
			}
		}
		cancel()
	}
	if len(failures) > 0 {
		return fmt.Errorf("DNSSEC parent checks failed: %s", strings.Join(failures, "; "))
	}
	return nil
}

func queryZoneSOARRSIGExpiry(ctx context.Context, name string) (time.Time, error) {
	question := new(mdns.Msg)
	question.SetQuestion(mdns.Fqdn(name), mdns.TypeSOA)
	question.RecursionDesired = true
	question.CheckingDisabled = true
	question.SetEdns0(1232, true)
	response, err := exchangeConfiguredResolvers(ctx, question)
	if err != nil {
		return time.Time{}, err
	}
	if response.Rcode != mdns.RcodeSuccess {
		return time.Time{}, fmt.Errorf("resolver returned %s for SOA", mdns.RcodeToString[response.Rcode])
	}
	return earliestSOARRSIGExpiry(response, name)
}

func earliestSOARRSIGExpiry(response *mdns.Msg, name string) (time.Time, error) {
	if response == nil {
		return time.Time{}, fmt.Errorf("resolver returned no DNS response")
	}
	var earliest time.Time
	for _, record := range response.Answer {
		signature, ok := record.(*mdns.RRSIG)
		if !ok || signature.TypeCovered != mdns.TypeSOA || !strings.EqualFold(strings.TrimSuffix(signature.Hdr.Name, "."), strings.TrimSuffix(name, ".")) {
			continue
		}
		expiry := time.Unix(int64(signature.Expiration), 0).UTC()
		if earliest.IsZero() || expiry.Before(earliest) {
			earliest = expiry
		}
	}
	if earliest.IsZero() {
		return time.Time{}, fmt.Errorf("resolver returned no SOA RRSIG")
	}
	return earliest, nil
}

func exchangeConfiguredResolvers(ctx context.Context, question *mdns.Msg) (*mdns.Msg, error) {
	config, err := mdns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("load DNS resolver configuration: %w", err)
	}
	if len(config.Servers) == 0 {
		return nil, fmt.Errorf("DNS resolver configuration has no nameservers")
	}
	client := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
	var lastErr error
	for _, server := range config.Servers {
		address := net.JoinHostPort(server, config.Port)
		response, _, exchangeErr := client.ExchangeContext(ctx, question, address)
		if exchangeErr != nil {
			lastErr = exchangeErr
			continue
		}
		if response.Truncated {
			client.Net = "tcp"
			response, _, exchangeErr = client.ExchangeContext(ctx, question, address)
			client.Net = "udp"
			if exchangeErr != nil {
				lastErr = exchangeErr
				continue
			}
		}
		if response.Rcode != mdns.RcodeSuccess && response.Rcode != mdns.RcodeNameError {
			lastErr = fmt.Errorf("resolver returned %s", mdns.RcodeToString[response.Rcode])
			continue
		}
		return response, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no resolver returned a DNS response")
	}
	return nil, lastErr
}

func queryParentDS(ctx context.Context, name string) ([]*mdns.DS, error) {
	question := new(mdns.Msg)
	question.SetQuestion(mdns.Fqdn(name), mdns.TypeDS)
	question.RecursionDesired = true
	question.CheckingDisabled = true
	question.SetEdns0(1232, true)
	response, err := exchangeConfiguredResolvers(ctx, question)
	if err != nil {
		return nil, err
	}
	sets := make([]*mdns.DS, 0)
	for _, rr := range response.Answer {
		if ds, ok := rr.(*mdns.DS); ok && strings.EqualFold(strings.TrimSuffix(ds.Hdr.Name, "."), strings.TrimSuffix(name, ".")) {
			sets = append(sets, ds)
		}
	}
	return sets, nil
}

func parentDSMatches(name string, keys []model.DNSSECKey, observed []*mdns.DS) bool {
	expected := make(map[string]bool)
	for _, key := range keys {
		role := strings.ToLower(key.Role)
		if (role != "ksk" && role != "csk") || (key.State != "published" && key.State != "active") {
			continue
		}
		public := &mdns.DNSKEY{Hdr: mdns.RR_Header{Name: mdns.Fqdn(name), Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET}, Flags: key.Flags, Protocol: 3, Algorithm: key.Algorithm, PublicKey: key.PublicKey}
		for _, digest := range []uint8{mdns.SHA1, mdns.SHA256, mdns.SHA384} {
			if ds := public.ToDS(digest); ds != nil {
				expected[dsKey(ds)] = true
			}
		}
	}
	if len(expected) == 0 || len(observed) == 0 {
		return false
	}
	seen := make(map[string]bool, len(observed))
	for _, ds := range observed {
		key := dsKey(ds)
		if !expected[key] {
			return false
		}
		seen[key] = true
	}
	for key := range expected {
		if seen[key] {
			return true
		}
	}
	return false
}

func parentDSReferencedKeyIDs(name string, keys []model.DNSSECKey, observed []*mdns.DS) map[int64]bool {
	referenced := make(map[int64]bool)
	for _, key := range keys {
		role := strings.ToLower(key.Role)
		if (role == "ksk" || role == "csk") && (key.State == "published" || key.State == "active") && parentDSReferencesKey(name, key, observed) {
			referenced[key.ID] = true
		}
	}
	return referenced
}

func parentDSReferencesKey(name string, key model.DNSSECKey, observed []*mdns.DS) bool {
	public := &mdns.DNSKEY{Hdr: mdns.RR_Header{Name: mdns.Fqdn(name), Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET}, Flags: key.Flags, Protocol: 3, Algorithm: key.Algorithm, PublicKey: key.PublicKey}
	for _, digest := range []uint8{mdns.SHA1, mdns.SHA256, mdns.SHA384} {
		candidate := public.ToDS(digest)
		if candidate == nil {
			continue
		}
		for _, actual := range observed {
			if dsKey(candidate) == dsKey(actual) {
				return true
			}
		}
	}
	return false
}

func dsKey(ds *mdns.DS) string {
	return fmt.Sprintf("%s/%d/%d/%d/%s", strings.ToLower(strings.TrimSuffix(ds.Hdr.Name, ".")), ds.KeyTag, ds.Algorithm, ds.DigestType, strings.ToUpper(ds.Digest))
}

func parentDSStrings(records []*mdns.DS) []string {
	values := make([]string, 0, len(records))
	for _, ds := range records {
		values = append(values, fmt.Sprintf("%s %d %d %d %s", ds.Hdr.Name, ds.KeyTag, ds.Algorithm, ds.DigestType, strings.ToUpper(ds.Digest)))
	}
	return values
}
