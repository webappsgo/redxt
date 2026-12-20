package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/dhcpname"
)

// ClaimOrgDHCPLease atomically claims a candidate address or refreshes the
// client's current live lease. Scope-row locking serializes allocators for
// one scope across server instances.
func (s *Store) ClaimOrgDHCPLease(ctx context.Context, item OrgDHCPLease, now time.Time) (OrgDHCPLease, error) {
	if item.OrgID < 1 || item.ScopeID < 1 || strings.TrimSpace(item.ClientIdentifier) == "" || now.IsZero() ||
		item.StartsAt.IsZero() || item.ExpiresAt == nil || !item.ExpiresAt.After(now) {
		return OrgDHCPLease{}, errors.New("store: invalid DHCP lease claim")
	}
	switch item.State {
	case "offered", "active", "renewing", "rebinding":
	default:
		return OrgDHCPLease{}, errors.New("store: invalid DHCP lease claim state")
	}
	now = now.UTC()
	item.StartsAt = item.StartsAt.UTC()
	item.ExpiresAt = timePtr(item.ExpiresAt.UTC())
	var leaseID int64
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE org_dhcp_scopes SET updated_at = updated_at
			WHERE org_id = ? AND id = ? AND enabled = 1`, item.OrgID, item.ScopeID)
		if err := affected(result, err); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT `+orgDHCPLeaseColumns+` FROM org_dhcp_leases
			WHERE org_id = ? AND scope_id = ? AND state IN ('offered','active','renewing','rebinding','declined')
			AND expires_at IS NOT NULL AND expires_at <= ? ORDER BY expires_at, id LIMIT 500`,
			item.OrgID, item.ScopeID, database.FormatTime(now))
		if err != nil {
			return err
		}
		var expired []OrgDHCPLease
		for rows.Next() {
			lease, scanErr := scanOrgDHCPLease(rows.Scan)
			if scanErr != nil {
				_ = rows.Close()
				return scanErr
			}
			expired = append(expired, lease)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, lease := range expired {
			if lease.State == "active" || lease.State == "renewing" || lease.State == "rebinding" {
				if err := removeOrgDHCPLeaseDNS(ctx, tx, lease); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE org_dhcp_leases SET state = 'expired', updated_at = ? WHERE org_id = ? AND id = ?`,
				database.FormatTime(now), item.OrgID, lease.ID); err != nil {
				return err
			}
		}
		if item.ReservationID != nil {
			var validReservation bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM org_dhcp_reservations
				WHERE org_id = ? AND scope_id = ? AND id = ? AND client_identifier = ? AND address = ? AND enabled = 1)`,
				item.OrgID, item.ScopeID, *item.ReservationID, item.ClientIdentifier, item.Address).Scan(&validReservation); err != nil {
				return err
			}
			if !validReservation {
				return ErrConflict
			}
		} else {
			var hasReservation bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM org_dhcp_reservations
				WHERE org_id = ? AND scope_id = ? AND client_identifier = ? AND enabled = 1)`,
				item.OrgID, item.ScopeID, item.ClientIdentifier).Scan(&hasReservation); err != nil {
				return err
			}
			if hasReservation {
				return ErrConflict
			}
		}
		var reserved bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM org_dhcp_reservations
			WHERE org_id = ? AND scope_id = ? AND address = ? AND enabled = 1 AND client_identifier <> ?)`,
			item.OrgID, item.ScopeID, item.Address, item.ClientIdentifier).Scan(&reserved); err != nil {
			return err
		}
		if reserved {
			return ErrConflict
		}
		var occupied bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM org_dhcp_leases
			WHERE org_id = ? AND scope_id = ? AND address = ? AND client_identifier <> ?
			AND state IN ('offered','active','renewing','rebinding','declined')
			AND (expires_at IS NULL OR expires_at > ?))`,
			item.OrgID, item.ScopeID, item.Address, item.ClientIdentifier, database.FormatTime(now)).Scan(&occupied); err != nil {
			return err
		}
		if occupied {
			return ErrConflict
		}
		var existingID int64
		err = tx.QueryRowContext(ctx, `SELECT id FROM org_dhcp_leases WHERE org_id = ? AND scope_id = ?
			AND client_identifier = ? AND state IN ('offered','active','renewing','rebinding')
			AND (expires_at IS NULL OR expires_at > ?) ORDER BY id DESC LIMIT 1`,
			item.OrgID, item.ScopeID, item.ClientIdentifier, database.FormatTime(now)).Scan(&existingID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var previous OrgDHCPLease
		if existingID > 0 {
			previous, err = scanOrgDHCPLease(tx.QueryRowContext(ctx, `SELECT `+orgDHCPLeaseColumns+` FROM org_dhcp_leases
				WHERE org_id = ? AND id = ?`, item.OrgID, existingID).Scan)
			if err != nil {
				return err
			}
			if item.State == "offered" &&
				(previous.State == "active" || previous.State == "renewing" || previous.State == "rebinding") {
				if item.Address != previous.Address {
					return ErrConflict
				}
				leaseID = existingID
				return nil
			}
		}
		if existingID > 0 {
			result, err := tx.ExecContext(ctx, `UPDATE org_dhcp_leases SET reservation_id = ?, address = ?, hostname = CASE WHEN ? = '' THEN hostname ELSE ? END,
				state = ?, starts_at = ?, expires_at = ?, updated_at = ? WHERE org_id = ? AND scope_id = ? AND id = ?`,
				item.ReservationID, item.Address, item.Hostname, item.Hostname, item.State, database.FormatTime(item.StartsAt),
				database.FormatTime(*item.ExpiresAt), database.FormatTime(now), item.OrgID, item.ScopeID, existingID)
			if err := affected(result, err); err != nil {
				return err
			}
			leaseID = existingID
		} else {
			result, err = tx.ExecContext(ctx, `INSERT INTO org_dhcp_leases
				(org_id, scope_id, reservation_id, client_identifier, address, hostname, state, starts_at, expires_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, item.OrgID, item.ScopeID, item.ReservationID,
				item.ClientIdentifier, item.Address, item.Hostname, item.State, database.FormatTime(item.StartsAt),
				database.FormatTime(*item.ExpiresAt), database.FormatTime(now))
			if isUniqueViolation(err) {
				return ErrConflict
			}
			if err != nil {
				return err
			}
			leaseID, err = result.LastInsertId()
			if err != nil {
				return err
			}
		}
		if item.State != "active" {
			return nil
		}
		dnsLease := item
		if dnsLease.Hostname == "" && previous.ID > 0 {
			dnsLease.Hostname = previous.Hostname
		}
		return applyOrgDHCPDNSUpdate(ctx, tx, dnsLease, previous, now)
	})
	if err != nil {
		return OrgDHCPLease{}, err
	}
	return s.OrgDHCPLease(ctx, item.OrgID, leaseID)
}

// ExpireOrgDHCPLeases transitions one bounded batch of due leases and removes
// only DNS records still owned by each active lease identity.
func (s *Store) ExpireOrgDHCPLeases(ctx context.Context, now time.Time, limit int) (int, error) {
	if now.IsZero() || limit < 1 || limit > 500 {
		return 0, errors.New("store: invalid DHCP lease expiry batch")
	}
	now = now.UTC()
	expiredCount := 0
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+orgDHCPLeaseColumns+` FROM org_dhcp_leases
			WHERE state IN ('offered','active','renewing','rebinding','declined')
			AND expires_at IS NOT NULL AND expires_at <= ? ORDER BY expires_at, id LIMIT ?`,
			database.FormatTime(now), limit)
		if err != nil {
			return err
		}
		var leases []OrgDHCPLease
		for rows.Next() {
			lease, scanErr := scanOrgDHCPLease(rows.Scan)
			if scanErr != nil {
				_ = rows.Close()
				return scanErr
			}
			leases = append(leases, lease)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, lease := range leases {
			if lease.State == "active" || lease.State == "renewing" || lease.State == "rebinding" {
				if err := removeOrgDHCPLeaseDNS(ctx, tx, lease); err != nil {
					return err
				}
			}
			result, err := tx.ExecContext(ctx, `UPDATE org_dhcp_leases SET state = 'expired', updated_at = ?
				WHERE org_id = ? AND id = ? AND state = ?`, database.FormatTime(now), lease.OrgID, lease.ID, lease.State)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			expiredCount += int(count)
		}
		return nil
	})
	return expiredCount, err
}

type orgDHCPDNSUpdatePolicy struct {
	Enabled         bool   `json:"enabled"`
	ForwardZoneID   int64  `json:"forward_zone_id"`
	ReverseZoneID   *int64 `json:"reverse_zone_id"`
	DomainSuffix    string `json:"domain_suffix"`
	TTL             uint32 `json:"ttl"`
	UpdateForward   bool   `json:"update_forward"`
	UpdateReverse   *bool  `json:"update_reverse"`
	RemoveOnRelease *bool  `json:"remove_on_release"`
}

func applyOrgDHCPDNSUpdate(ctx context.Context, tx *sql.Tx, lease, previous OrgDHCPLease, now time.Time) error {
	var policyJSON []byte
	if err := tx.QueryRowContext(ctx, `SELECT dns_update_policy FROM org_dhcp_scopes WHERE org_id = ? AND id = ?`,
		lease.OrgID, lease.ScopeID).Scan(&policyJSON); err != nil {
		return err
	}
	var policy orgDHCPDNSUpdatePolicy
	if err := json.Unmarshal(policyJSON, &policy); err != nil {
		return err
	}
	if !policy.Enabled || lease.Hostname == "" {
		return nil
	}
	if policy.UpdateReverse != nil && *policy.UpdateReverse && policy.ReverseZoneID == nil {
		return ErrConflict
	}
	if policy.ForwardZoneID < 1 || policy.TTL < 60 || policy.TTL > 86400 {
		return ErrConflict
	}
	var zoneName, zoneKind, zoneStatus string
	if err := tx.QueryRowContext(ctx, `SELECT name, kind, status FROM zones WHERE org_id = ? AND id = ?`,
		lease.OrgID, policy.ForwardZoneID).Scan(&zoneName, &zoneKind, &zoneStatus); err != nil {
		return err
	}
	zoneName = strings.ToLower(dns.Fqdn(zoneName))
	if zoneKind != "primary" || zoneStatus != "active" {
		return ErrConflict
	}
	name := orgDHCPForwardName(lease.Hostname, policy.DomainSuffix)
	if _, valid := dns.IsDomainName(name); !valid || !dns.IsSubDomain(zoneName, name) {
		return ErrConflict
	}
	address, err := netip.ParseAddr(lease.Address)
	if err != nil || !address.IsValid() || address.Is4In6() {
		return ErrConflict
	}
	typeName := "AAAA"
	if address.Is4() {
		typeName = "A"
	}
	dhcid, err := dhcpname.DHCIDForLeaseIdentity(lease.ClientIdentifier, name)
	if err != nil {
		return ErrConflict
	}
	dhcidText := base64.StdEncoding.EncodeToString(dhcid)
	if previous.ID > 0 && (previous.Address != lease.Address || previous.Hostname != lease.Hostname) && orgDHCPRemoveOnRelease(policy) {
		oldName := orgDHCPForwardName(previous.Hostname, policy.DomainSuffix)
		if orgDHCPUpdateReverse(policy) {
			if err := removeOwnedOrgDHCPPTR(ctx, tx, lease.OrgID, policy, oldName, previous); err != nil {
				return err
			}
		}
		if orgDHCPRemoveOnRelease(policy) {
			if err := removeOwnedOrgDHCPForwardRecords(ctx, tx, lease.OrgID, policy.ForwardZoneID, oldName, previous, policy.UpdateForward); err != nil {
				return err
			}
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, type, rdata FROM records WHERE zone_id = ? AND name = ? AND type IN ('A','AAAA','DHCID') ORDER BY id`,
		policy.ForwardZoneID, name)
	if err != nil {
		return err
	}
	type existingRecord struct {
		id         int64
		kind, data string
	}
	var records []existingRecord
	for rows.Next() {
		var record existingRecord
		if err := rows.Scan(&record.id, &record.kind, &record.data); err != nil {
			_ = rows.Close()
			return err
		}
		records = append(records, record)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	var existingDHCID bool
	var addressID int64
	for _, record := range records {
		switch record.kind {
		case "DHCID":
			if existingDHCID || record.data != dhcidText {
				return ErrConflict
			}
			existingDHCID = true
		case typeName:
			if addressID != 0 {
				return ErrConflict
			}
			addressID = record.id
		}
	}
	if !existingDHCID && len(records) != 0 {
		return ErrConflict
	}
	if policy.UpdateForward {
		if addressID == 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO records (zone_id, name, type, class, ttl, rdata, created_at, updated_at)
				VALUES (?, ?, ?, 'IN', ?, ?, ?, ?)`, policy.ForwardZoneID, name, typeName, policy.TTL,
				address.String(), database.FormatTime(now), database.FormatTime(now)); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `UPDATE records SET ttl = ?, rdata = ?, updated_at = ? WHERE id = ?`,
			policy.TTL, address.String(), database.FormatTime(now), addressID); err != nil {
			return err
		}
	}
	if !existingDHCID {
		if _, err := tx.ExecContext(ctx, `INSERT INTO records (zone_id, name, type, class, ttl, rdata, created_at, updated_at)
			VALUES (?, ?, 'DHCID', 'IN', ?, ?, ?, ?)`, policy.ForwardZoneID, name, policy.TTL,
			dhcidText, database.FormatTime(now), database.FormatTime(now)); err != nil {
			return err
		}
	}
	if err := appendZoneVersionTx(ctx, tx, lease.OrgID, policy.ForwardZoneID, 0); err != nil {
		return err
	}
	if orgDHCPUpdateReverse(policy) {
		return updateOrgDHCPPTR(ctx, tx, lease.OrgID, policy, name, address, existingDHCID, now)
	}
	return nil
}

func updateOrgDHCPPTR(ctx context.Context, tx *sql.Tx, orgID int64, policy orgDHCPDNSUpdatePolicy, name string, address netip.Addr, hadDHCID bool, updatedAt time.Time) error {
	if policy.ReverseZoneID == nil {
		return ErrConflict
	}
	reverseName, err := dns.ReverseAddr(address.String())
	if err != nil {
		return ErrConflict
	}
	reverseName = dns.Fqdn(strings.ToLower(reverseName))
	var zoneName, kind, status string
	if err := tx.QueryRowContext(ctx, `SELECT name, kind, status FROM zones WHERE org_id = ? AND id = ?`,
		orgID, *policy.ReverseZoneID).Scan(&zoneName, &kind, &status); err != nil {
		return err
	}
	zoneName = dns.Fqdn(strings.ToLower(zoneName))
	if kind != "primary" || status != "active" || !dns.IsSubDomain(zoneName, reverseName) {
		return ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, rdata FROM records WHERE zone_id = ? AND name = ? AND type = 'PTR' ORDER BY id`,
		*policy.ReverseZoneID, reverseName)
	if err != nil {
		return err
	}
	type ptrRecord struct {
		id   int64
		data string
	}
	var records []ptrRecord
	for rows.Next() {
		var record ptrRecord
		if err := rows.Scan(&record.id, &record.data); err != nil {
			_ = rows.Close()
			return err
		}
		records = append(records, record)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(records) > 1 || len(records) > 0 && !hadDHCID {
		return ErrConflict
	}
	if len(records) == 1 {
		if !strings.EqualFold(dns.Fqdn(records[0].data), name) {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `UPDATE records SET ttl = ?, updated_at = ? WHERE id = ?`,
			policy.TTL, database.FormatTime(updatedAt), records[0].id); err != nil {
			return err
		}
	} else if _, err := tx.ExecContext(ctx, `INSERT INTO records (zone_id, name, type, class, ttl, rdata, created_at, updated_at)
		VALUES (?, ?, 'PTR', 'IN', ?, ?, ?, ?)`, *policy.ReverseZoneID, reverseName, policy.TTL, name,
		database.FormatTime(updatedAt), database.FormatTime(updatedAt)); err != nil {
		return err
	}
	return appendZoneVersionTx(ctx, tx, orgID, *policy.ReverseZoneID, 0)
}

func removeOwnedOrgDHCPPTR(ctx context.Context, tx *sql.Tx, orgID int64, policy orgDHCPDNSUpdatePolicy, name string, lease OrgDHCPLease) error {
	if policy.ReverseZoneID == nil {
		return nil
	}
	dhcid, err := dhcpname.DHCIDForLeaseIdentity(lease.ClientIdentifier, name)
	if err != nil {
		return nil
	}
	var stored string
	err = tx.QueryRowContext(ctx, `SELECT rdata FROM records WHERE zone_id = ? AND name = ? AND type = 'DHCID'`,
		policy.ForwardZoneID, name).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) || err == nil && stored != base64.StdEncoding.EncodeToString(dhcid) {
		return nil
	}
	if err != nil {
		return err
	}
	address, err := netip.ParseAddr(lease.Address)
	if err != nil || !address.IsValid() || address.Is4In6() {
		return nil
	}
	reverseName, err := dns.ReverseAddr(address.String())
	if err != nil {
		return err
	}
	reverseName = dns.Fqdn(strings.ToLower(reverseName))
	rows, err := tx.QueryContext(ctx, `SELECT id, rdata FROM records WHERE zone_id = ? AND name = ? AND type = 'PTR' ORDER BY id`,
		*policy.ReverseZoneID, reverseName)
	if err != nil {
		return err
	}
	var removeIDs []int64
	for rows.Next() {
		var id int64
		var target string
		if err := rows.Scan(&id, &target); err != nil {
			_ = rows.Close()
			return err
		}
		if strings.EqualFold(dns.Fqdn(target), name) {
			removeIDs = append(removeIDs, id)
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range removeIDs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE zone_id = ? AND id = ? AND type = 'PTR'`, *policy.ReverseZoneID, id); err != nil {
			return err
		}
	}
	if len(removeIDs) == 0 {
		return nil
	}
	return appendZoneVersionTx(ctx, tx, orgID, *policy.ReverseZoneID, 0)
}

func removeOrgDHCPLeaseDNS(ctx context.Context, tx *sql.Tx, lease OrgDHCPLease) error {
	if lease.Hostname == "" {
		return nil
	}
	var policyJSON []byte
	if err := tx.QueryRowContext(ctx, `SELECT dns_update_policy FROM org_dhcp_scopes WHERE org_id = ? AND id = ?`,
		lease.OrgID, lease.ScopeID).Scan(&policyJSON); err != nil {
		return err
	}
	var policy orgDHCPDNSUpdatePolicy
	if err := json.Unmarshal(policyJSON, &policy); err != nil {
		return err
	}
	if !policy.Enabled || !orgDHCPRemoveOnRelease(policy) || policy.ForwardZoneID < 1 {
		return nil
	}
	name := orgDHCPForwardName(lease.Hostname, policy.DomainSuffix)
	if orgDHCPUpdateReverse(policy) {
		if err := removeOwnedOrgDHCPPTR(ctx, tx, lease.OrgID, policy, name, lease); err != nil {
			return err
		}
	}
	return removeOwnedOrgDHCPForwardRecords(ctx, tx, lease.OrgID, policy.ForwardZoneID, name, lease, policy.UpdateForward)
}

func orgDHCPRemoveOnRelease(policy orgDHCPDNSUpdatePolicy) bool {
	return policy.RemoveOnRelease == nil || *policy.RemoveOnRelease
}

func orgDHCPUpdateReverse(policy orgDHCPDNSUpdatePolicy) bool {
	return policy.UpdateReverse != nil && *policy.UpdateReverse && policy.ReverseZoneID != nil
}

func orgDHCPForwardName(hostname, suffix string) string {
	name := strings.ToLower(strings.TrimSuffix(hostname, "."))
	if name != "" && !strings.Contains(name, ".") {
		name += "." + strings.TrimSuffix(strings.ToLower(suffix), ".")
	}
	return dns.Fqdn(name)
}

func removeOwnedOrgDHCPForwardRecords(ctx context.Context, tx *sql.Tx, orgID, zoneID int64, name string, lease OrgDHCPLease, removeAddress bool) error {
	if name == "." {
		return nil
	}
	dhcid, err := dhcpname.DHCIDForLeaseIdentity(lease.ClientIdentifier, name)
	if err != nil {
		return nil
	}
	dhcidText := base64.StdEncoding.EncodeToString(dhcid)
	var stored string
	err = tx.QueryRowContext(ctx, `SELECT rdata FROM records WHERE zone_id = ? AND name = ? AND type = 'DHCID'`, zoneID, name).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) || err == nil && stored != dhcidText {
		return nil
	}
	if err != nil {
		return err
	}
	changed := false
	if removeAddress {
		address, err := netip.ParseAddr(lease.Address)
		if err != nil || !address.IsValid() || address.Is4In6() {
			return nil
		}
		typeName := "AAAA"
		if address.Is4() {
			typeName = "A"
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM records WHERE zone_id = ? AND name = ? AND type = ? AND rdata = ?`, zoneID, name, typeName, address.String())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		changed = count > 0
	}
	anotherLiveBinding, err := hasOtherLiveOrgDHCPBinding(ctx, tx, orgID, zoneID, name, lease)
	if err != nil {
		return err
	}
	if !anotherLiveBinding {
		result, err := tx.ExecContext(ctx, `DELETE FROM records WHERE zone_id = ? AND name = ? AND type = 'DHCID' AND rdata = ?`, zoneID, name, dhcidText)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		changed = changed || count > 0
	}
	if !changed {
		return nil
	}
	return appendZoneVersionTx(ctx, tx, orgID, zoneID, 0)
}

func hasOtherLiveOrgDHCPBinding(ctx context.Context, tx *sql.Tx, orgID, zoneID int64, name string, lease OrgDHCPLease) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT l.hostname, s.dns_update_policy FROM org_dhcp_leases l
		JOIN org_dhcp_scopes s ON s.org_id = l.org_id AND s.id = l.scope_id
		WHERE l.org_id = ? AND l.client_identifier = ? AND l.id <> ?
		AND l.state IN ('active','renewing','rebinding')`, orgID, lease.ClientIdentifier, lease.ID)
	if err != nil {
		return false, err
	}
	type candidate struct {
		hostname string
		policy   []byte
	}
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err := rows.Scan(&item.hostname, &item.policy); err != nil {
			_ = rows.Close()
			return false, err
		}
		candidates = append(candidates, item)
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	for _, item := range candidates {
		var policy orgDHCPDNSUpdatePolicy
		if err := json.Unmarshal(item.policy, &policy); err != nil {
			return false, err
		}
		if policy.Enabled && policy.ForwardZoneID == zoneID && (policy.UpdateForward || orgDHCPUpdateReverse(policy)) &&
			orgDHCPForwardName(item.hostname, policy.DomainSuffix) == name {
			return true, nil
		}
	}
	return false, nil
}

// ReleaseOrgDHCPLeaseForClient releases only the live binding matching the
// client's identifier and address in its enabled scope.
func (s *Store) ReleaseOrgDHCPLeaseForClient(ctx context.Context, orgID, scopeID int64, clientIdentifier, address string, now time.Time) (OrgDHCPLease, error) {
	if orgID < 1 || scopeID < 1 || strings.TrimSpace(clientIdentifier) == "" || strings.TrimSpace(address) == "" || now.IsZero() {
		return OrgDHCPLease{}, errors.New("store: invalid DHCP client lease release")
	}
	now = now.UTC()
	var leaseID int64
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE org_dhcp_scopes SET updated_at = updated_at
			WHERE org_id = ? AND id = ? AND enabled = 1`, orgID, scopeID)
		if err := affected(result, err); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT id FROM org_dhcp_leases
			WHERE org_id = ? AND scope_id = ? AND client_identifier = ? AND address = ?
			AND state IN ('active','renewing','rebinding') AND (expires_at IS NULL OR expires_at > ?)
			ORDER BY starts_at DESC, id DESC LIMIT 1`,
			orgID, scopeID, clientIdentifier, address, database.FormatTime(now)).Scan(&leaseID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, `UPDATE org_dhcp_leases SET state = 'released', updated_at = ?
			WHERE org_id = ? AND scope_id = ? AND id = ? AND client_identifier = ? AND address = ?
			AND state IN ('active','renewing','rebinding')`,
			database.FormatTime(now), orgID, scopeID, leaseID, clientIdentifier, address)
		if err := affected(result, err); err != nil {
			return err
		}
		lease, err := scanOrgDHCPLease(tx.QueryRowContext(ctx, `SELECT `+orgDHCPLeaseColumns+` FROM org_dhcp_leases WHERE org_id = ? AND id = ?`, orgID, leaseID).Scan)
		if err != nil {
			return err
		}
		return removeOrgDHCPLeaseDNS(ctx, tx, lease)
	})
	if err != nil {
		return OrgDHCPLease{}, err
	}
	return s.OrgDHCPLease(ctx, orgID, leaseID)
}

// DeclineOrgDHCPLeaseForClient changes only an assigned live client lease to
// declined, preserving the binding identity and preventing an unassigned
// client from reserving arbitrary addresses.
func (s *Store) DeclineOrgDHCPLeaseForClient(ctx context.Context, orgID, scopeID int64, clientIdentifier, address string, now time.Time) (OrgDHCPLease, error) {
	if orgID < 1 || scopeID < 1 || strings.TrimSpace(clientIdentifier) == "" || strings.TrimSpace(address) == "" || now.IsZero() {
		return OrgDHCPLease{}, errors.New("store: invalid DHCP client lease decline")
	}
	now = now.UTC()
	var leaseID int64
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE org_dhcp_scopes SET updated_at = updated_at
			WHERE org_id = ? AND id = ? AND enabled = 1`, orgID, scopeID)
		if err := affected(result, err); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT id FROM org_dhcp_leases
			WHERE org_id = ? AND scope_id = ? AND client_identifier = ? AND address = ?
			AND state IN ('active','renewing','rebinding') AND (expires_at IS NULL OR expires_at > ?)
			ORDER BY starts_at DESC, id DESC LIMIT 1`, orgID, scopeID, clientIdentifier, address,
			database.FormatTime(now)).Scan(&leaseID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, `UPDATE org_dhcp_leases SET state = 'declined', expires_at = NULL, updated_at = ?
			WHERE org_id = ? AND scope_id = ? AND id = ? AND client_identifier = ? AND address = ?
			AND state IN ('active','renewing','rebinding')`, database.FormatTime(now), orgID, scopeID,
			leaseID, clientIdentifier, address)
		if err := affected(result, err); err != nil {
			return err
		}
		lease, err := scanOrgDHCPLease(tx.QueryRowContext(ctx, `SELECT `+orgDHCPLeaseColumns+` FROM org_dhcp_leases WHERE org_id = ? AND id = ?`, orgID, leaseID).Scan)
		if err != nil {
			return err
		}
		return removeOrgDHCPLeaseDNS(ctx, tx, lease)
	})
	if err != nil {
		return OrgDHCPLease{}, err
	}
	return s.OrgDHCPLease(ctx, orgID, leaseID)
}

// DeclineOrgDHCPAddress holds an address reported in DHCPDECLINE until an
// administrator resolves the conflict and releases the declined record.
func (s *Store) DeclineOrgDHCPAddress(ctx context.Context, orgID, scopeID int64, clientIdentifier, address string, now time.Time) (OrgDHCPLease, error) {
	if orgID < 1 || scopeID < 1 || strings.TrimSpace(clientIdentifier) == "" || strings.TrimSpace(address) == "" || now.IsZero() {
		return OrgDHCPLease{}, errors.New("store: invalid DHCP client address decline")
	}
	now = now.UTC()
	var leaseID int64
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE org_dhcp_scopes SET updated_at = updated_at
			WHERE org_id = ? AND id = ? AND enabled = 1`, orgID, scopeID)
		if err := affected(result, err); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT id FROM org_dhcp_leases
			WHERE org_id = ? AND scope_id = ? AND address = ? AND state = 'declined'
			AND (expires_at IS NULL OR expires_at > ?) ORDER BY id LIMIT 1`,
			orgID, scopeID, address, database.FormatTime(now)).Scan(&leaseID)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		result, err = tx.ExecContext(ctx, `INSERT INTO org_dhcp_leases
			(org_id, scope_id, client_identifier, address, state, starts_at, expires_at, updated_at)
			VALUES (?, ?, ?, ?, 'declined', ?, NULL, ?)`, orgID, scopeID, clientIdentifier, address,
			database.FormatTime(now), database.FormatTime(now))
		if err != nil {
			return err
		}
		leaseID, err = result.LastInsertId()
		return err
	})
	if err != nil {
		return OrgDHCPLease{}, err
	}
	return s.OrgDHCPLease(ctx, orgID, leaseID)
}

func timePtr(value time.Time) *time.Time { return &value }
