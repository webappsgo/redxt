package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/database"
	redns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/model"
)

// ActiveZoneByName resolves one active, ownership-verified zone within the
// organization authenticated by the caller.
func (s *Store) ActiveZoneByName(ctx context.Context, orgID int64, name string) (model.Zone, error) {
	canonical := mdns.CanonicalName(strings.TrimSpace(name))
	if _, ok := mdns.IsDomainName(canonical); !ok {
		return model.Zone{}, ErrNotFound
	}
	var zone model.Zone
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		zone, scanErr = scanZone(row.Scan)
		return scanErr
	}, `SELECT `+zoneColumns+` FROM zones
		WHERE org_id = ? AND lower(name) = ? AND status = 'active' AND verified_at IS NOT NULL`, orgID, canonical)
	return zone, notFound(err)
}

// ActiveZoneByNameGlobal resolves an active verified zone for a DNS protocol
// identity whose organization is derived from the zone itself.
func (s *Store) ActiveZoneByNameGlobal(ctx context.Context, name string) (model.Zone, error) {
	canonical := mdns.CanonicalName(strings.TrimSpace(name))
	if _, ok := mdns.IsDomainName(canonical); !ok {
		return model.Zone{}, ErrNotFound
	}
	var zone model.Zone
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		zone, scanErr = scanZone(row.Scan)
		return scanErr
	}, `SELECT `+zoneColumns+` FROM zones
		WHERE lower(name) = ? AND status = 'active' AND verified_at IS NOT NULL`, canonical)
	return zone, notFound(err)
}

// ApplyDNSUpdate evaluates and persists one validated UPDATE message with its
// zone version and serial change in a single serializable transaction.
func (s *Store) ApplyDNSUpdate(ctx context.Context, orgID, zoneID int64, update redns.UpdateRequest, actorID int64) (int, bool, error) {
	return s.ApplyDNSUpdateAs(ctx, orgID, zoneID, update, model.ActorTSIG, actorID)
}

// ApplyDNSUpdateAs persists one RFC 2136 update and records its protocol
// identity type in the organization audit trail.
func (s *Store) ApplyDNSUpdateAs(ctx context.Context, orgID, zoneID int64, update redns.UpdateRequest, actorType string, actorID int64) (int, bool, error) {
	if actorType != model.ActorTSIG && actorType != model.ActorGSSTSIG && actorType != model.ActorSIG0 {
		return mdns.RcodeRefused, false, fmt.Errorf("store: unsupported DNS update actor type")
	}
	rcode := mdns.RcodeSuccess
	changed := false
	err := database.WithTransactionOpts(ctx, s.db, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		zone, err := loadZoneTx(ctx, tx, orgID, zoneID)
		if err != nil {
			return err
		}
		if zone.Kind != "primary" || zone.Status != "active" || zone.VerifiedAt == nil ||
			mdns.CanonicalName(zone.Name) != mdns.CanonicalName(update.ZoneName) || update.ZoneClass != mdns.ClassINET {
			rcode = mdns.RcodeNotAuth
			return nil
		}
		stored, err := loadZoneRecordsTx(ctx, tx, orgID, zoneID)
		if err != nil {
			return err
		}
		currentSOA, err := zoneSOAForUpdate(zone)
		if err != nil {
			return err
		}
		current := make([]mdns.RR, 0, len(stored)+1)
		storedByRR := make(map[string][]modelRecordID, len(stored))
		for _, record := range stored {
			rr, parseErr := storedRecordToUpdateRR(record)
			if parseErr != nil {
				return fmt.Errorf("store: parse stored DNS record %d: %w", record.ID, parseErr)
			}
			if rr.Header().Rrtype != mdns.TypeSOA || mdns.CanonicalName(rr.Header().Name) != mdns.CanonicalName(zone.Name) {
				current = append(current, rr)
			}
			storedByRR[rr.String()] = append(storedByRR[rr.String()], modelRecordID{id: record.ID})
		}
		current = append(current, currentSOA)
		result, resultCode, didChange := redns.ApplyUpdateRequest(update, current)
		rcode = resultCode
		changed = didChange
		resultRecords := make([]mdns.RR, 0, len(result))
		var updatedSOA *mdns.SOA
		for _, record := range result {
			if soa, ok := record.(*mdns.SOA); ok && mdns.CanonicalName(soa.Hdr.Name) == mdns.CanonicalName(zone.Name) {
				updatedSOA = soa
				continue
			}
			resultRecords = append(resultRecords, record)
		}
		soaChanged := updatedSOA != nil && currentSOA.String() != updatedSOA.String()
		details, err := json.Marshal(struct {
			Zone       string `json:"zone"`
			RCode      int    `json:"rcode"`
			Changed    bool   `json:"changed"`
			Operations int    `json:"operations"`
		}{
			Zone:       mdns.CanonicalName(zone.Name),
			RCode:      resultCode,
			Changed:    didChange,
			Operations: len(update.Operations),
		})
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO organization_audit (org_id, event, actor_type, actor_id, target_id, details, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			orgID, EventDNSUpdateAttempt, actorType, actorID, zoneID, string(details), database.FormatTime(now())); err != nil {
			return err
		}
		if resultCode != mdns.RcodeSuccess || !didChange {
			return nil
		}
		if soaChanged {
			if _, err := tx.ExecContext(ctx,
				`UPDATE zones SET serial = ?, soa_mname = ?, soa_rname = ?, refresh = ?, retry = ?,
				 expire = ?, minimum_ttl = ?, soa_ttl = ?, updated_at = ? WHERE org_id = ? AND id = ?`,
				updatedSOA.Serial, updatedSOA.Ns, updatedSOA.Mbox, updatedSOA.Refresh, updatedSOA.Retry,
				updatedSOA.Expire, updatedSOA.Minttl, updatedSOA.Hdr.Ttl, database.FormatTime(now()), orgID, zoneID); err != nil {
				return err
			}
		}
		remaining := make(map[string]int, len(storedByRR))
		for key, ids := range storedByRR {
			remaining[key] = len(ids)
		}
		resultCounts := make(map[string]int, len(resultRecords))
		for _, rr := range resultRecords {
			resultCounts[rr.String()]++
		}
		for key, ids := range storedByRR {
			remove := len(ids) - resultCounts[key]
			for index := 0; index < remove; index++ {
				if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE id = ? AND zone_id = ?`, ids[index].id, zoneID); err != nil {
					return err
				}
			}
			remaining[key] -= remove
		}
		for _, rr := range resultRecords {
			key := rr.String()
			if remaining[key] > 0 {
				remaining[key]--
				continue
			}
			name, ttl, class, recordType, rdata, parseErr := splitUpdateRR(rr)
			if parseErr != nil {
				return parseErr
			}
			timestamp := database.FormatTime(now())
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO records (zone_id, name, type, class, ttl, rdata, healthy, disabled, created_at, updated_at)
				 VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?)`,
				zoneID, name, recordType, class, ttl, rdata, timestamp, timestamp); err != nil {
				return err
			}
		}
		return appendZoneVersionSourceTxWithSerial(ctx, tx, orgID, zoneID, actorID, "rfc2136", soaChanged)
	})
	return rcode, changed, err
}

func zoneSOAForUpdate(zone model.Zone) (*mdns.SOA, error) {
	name := mdns.Fqdn(strings.TrimSpace(zone.Name))
	mname := strings.TrimSpace(zone.MName)
	if mname == "" {
		mname = "ns." + name
		if name == "." {
			mname = "ns."
		}
	}
	mname = mdns.Fqdn(mname)
	rname := strings.TrimSpace(zone.RName)
	if rname == "" {
		rname = "hostmaster." + name
		if name == "." {
			rname = "hostmaster."
		}
	}
	rname = mdns.Fqdn(rname)
	ttl := zone.SOATTL
	if ttl == 0 {
		ttl = 3600
	}
	minimumTTL := zone.MinimumTTL
	if minimumTTL == 0 {
		minimumTTL = 3600
	}
	refresh, retry, expire := zone.Refresh, zone.Retry, zone.Expire
	if refresh == 0 {
		refresh = 86400
	}
	if retry == 0 {
		retry = 7200
	}
	if expire == 0 {
		expire = 3600000
	}
	rr, err := mdns.NewRR(fmt.Sprintf("%s %d IN SOA %s %s %d %d %d %d %d",
		name, ttl, mname, rname, zone.Serial, refresh, retry, expire, minimumTTL))
	if err != nil {
		return nil, fmt.Errorf("store: build authoritative zone SOA: %w", err)
	}
	soa, ok := rr.(*mdns.SOA)
	if !ok {
		return nil, fmt.Errorf("store: built authoritative zone SOA has type %T", rr)
	}
	return soa, nil
}

type modelRecordID struct {
	id int64
}

func storedRecordToUpdateRR(record model.Record) (mdns.RR, error) {
	owner := mdns.Fqdn(strings.TrimSpace(record.Name))
	class := strings.ToUpper(strings.TrimSpace(record.Class))
	if class == "" {
		class = "IN"
	}
	recordType := strings.ToUpper(strings.TrimSpace(record.Type))
	return mdns.NewRR(fmt.Sprintf("%s %d %s %s %s", owner, record.TTL, class, recordType, record.RData))
}

func splitUpdateRR(record mdns.RR) (string, uint32, string, string, string, error) {
	if record == nil {
		return "", 0, "", "", "", fmt.Errorf("store: UPDATE contains a nil record")
	}
	header := record.Header()
	class, hasClass := mdns.ClassToString[header.Class]
	recordType, hasType := mdns.TypeToString[header.Rrtype]
	text := record.String()
	fields := make([]string, 4)
	offset := 0
	for index := range fields {
		remaining := strings.TrimLeft(text[offset:], " \t\r\n")
		offset = len(text) - len(remaining)
		separator := strings.IndexAny(remaining, " \t\r\n")
		if separator < 0 {
			return "", 0, "", "", "", fmt.Errorf("store: UPDATE record cannot be represented in presentation format")
		}
		fields[index] = remaining[:separator]
		offset += separator
	}
	rdata := strings.TrimSpace(text[offset:])
	if !hasClass || !hasType || rdata == "" {
		return "", 0, "", "", "", fmt.Errorf("store: UPDATE record cannot be represented in presentation format")
	}
	return mdns.CanonicalName(header.Name), header.Ttl, class, recordType, rdata, nil
}
