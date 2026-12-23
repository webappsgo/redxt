package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

const EventZoneVersionRestored = "zone.version_restored"

const zoneColumns = `id, org_id, name, kind, view, serial, serial_policy,
	soa_mname, soa_rname, refresh, retry, expire, minimum_ttl, soa_ttl, soa_comment, default_ttl,
	dnssec_enabled, nsec3, status, verification_token_hash, verification_token_encrypted, verified_at,
	created_at, updated_at, primaries, also_notify, allow_transfer`

const recordColumns = `r.id, r.zone_id, r.name, r.type, r.class, r.ttl,
	r.rdata, r.priority, r.weight, r.geo_scope, r.healthy, r.disabled,
	r.comment, r.created_at, r.updated_at`

func scanZone(scan func(...any) error) (model.Zone, error) {
	var zone model.Zone
	var serial, refresh, retry, expire, minimum, soaTTL, defaultTTL int64
	var dnssec, nsec3 int
	var verified, created, updated any
	var primaries, alsoNotify, allowTransfer string
	err := scan(&zone.ID, &zone.OrgID, &zone.Name, &zone.Kind, &zone.View,
		&serial, &zone.SerialPolicy, &zone.MName, &zone.RName, &refresh,
		&retry, &expire, &minimum, &soaTTL, &zone.SOAComment, &defaultTTL, &dnssec, &nsec3,
		&zone.Status, &zone.VerificationTokenHash, &zone.VerificationTokenEncrypted, &verified, &created, &updated, &primaries, &alsoNotify, &allowTransfer)
	if err != nil {
		return model.Zone{}, err
	}
	zone.Serial, zone.Refresh, zone.Retry = uint32(serial), uint32(refresh), uint32(retry)
	zone.Expire, zone.MinimumTTL, zone.SOATTL, zone.DefaultTTL = uint32(expire), uint32(minimum), uint32(soaTTL), uint32(defaultTTL)
	zone.DNSSECEnabled, zone.NSEC3 = dnssec != 0, nsec3 != 0
	if primaries != "" {
		if err := json.Unmarshal([]byte(primaries), &zone.Primaries); err != nil {
			return model.Zone{}, fmt.Errorf("store: decode zone primary servers: %w", err)
		}
	}
	if zone.Primaries == nil {
		zone.Primaries = []string{}
	}
	if alsoNotify != "" {
		if err := json.Unmarshal([]byte(alsoNotify), &zone.AlsoNotify); err != nil {
			return model.Zone{}, fmt.Errorf("store: decode zone notification targets: %w", err)
		}
	}
	if zone.AlsoNotify == nil {
		zone.AlsoNotify = []string{}
	}
	if allowTransfer != "" {
		if err := json.Unmarshal([]byte(allowTransfer), &zone.AllowTransfer); err != nil {
			return model.Zone{}, fmt.Errorf("store: decode zone transfer networks: %w", err)
		}
	}
	if zone.AllowTransfer == nil {
		zone.AllowTransfer = []string{}
	}
	if scanned := database.ScanTime(verified); !scanned.IsZero() {
		zone.VerifiedAt = &scanned
	}
	zone.CreatedAt, zone.UpdatedAt = database.ScanTime(created), database.ScanTime(updated)
	return zone, nil
}

func scanRecord(scan func(...any) error) (model.Record, error) {
	var record model.Record
	var ttl int64
	var healthy, disabled int
	var created, updated any
	err := scan(&record.ID, &record.ZoneID, &record.Name, &record.Type,
		&record.Class, &ttl, &record.RData, &record.Priority, &record.Weight,
		&record.GeoScope, &healthy, &disabled, &record.Comment, &created, &updated)
	if err != nil {
		return model.Record{}, err
	}
	record.TTL, record.Healthy, record.Disabled = uint32(ttl), healthy != 0, disabled != 0
	record.CreatedAt, record.UpdatedAt = database.ScanTime(created), database.ScanTime(updated)
	return record, nil
}

func actorIDValue(values []int64) int64 {
	if len(values) == 0 {
		return 0
	}
	return values[0]
}

func initialZoneSerial(policy string, at time.Time) uint32 {
	switch policy {
	case "unixtime":
		return uint32(at.UTC().Unix())
	case "increment":
		return 1
	default:
		value, _ := strconv.ParseUint(at.UTC().Format("20060102")+"00", 10, 32)
		return uint32(value)
	}
}

func nextZoneSerial(current uint32, policy string, at time.Time) uint32 {
	var candidate uint32
	switch policy {
	case "unixtime":
		candidate = uint32(at.UTC().Unix())
	case "date":
		value, _ := strconv.ParseUint(at.UTC().Format("20060102")+"00", 10, 32)
		candidate = uint32(value)
	}
	if policy == "increment" || int32(candidate-current) <= 0 {
		return current + 1
	}
	return candidate
}

func loadZoneTx(ctx context.Context, tx *sql.Tx, orgID, zoneID int64) (model.Zone, error) {
	zone, err := scanZone(func(dest ...any) error {
		return tx.QueryRowContext(ctx, `SELECT `+zoneColumns+` FROM zones WHERE org_id = ? AND id = ?`, orgID, zoneID).Scan(dest...)
	})
	return zone, notFound(err)
}

func loadZoneRecordsTx(ctx context.Context, tx *sql.Tx, orgID, zoneID int64) ([]model.Record, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT `+recordColumns+` FROM records r JOIN zones z ON z.id = r.zone_id
		 WHERE z.org_id = ? AND z.id = ? ORDER BY r.name, r.type, r.id`, orgID, zoneID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var records []model.Record
	for rows.Next() {
		record, scanErr := scanRecord(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func appendZoneVersionTx(ctx context.Context, tx *sql.Tx, orgID, zoneID, actorID int64) error {
	return appendZoneVersionSourceTx(ctx, tx, orgID, zoneID, actorID, "user")
}

func appendZoneVersionSourceTx(ctx context.Context, tx *sql.Tx, orgID, zoneID, actorID int64, source string) error {
	return appendZoneVersionSourceTxWithSerial(ctx, tx, orgID, zoneID, actorID, source, false)
}

func appendZoneVersionSourceTxWithSerial(ctx context.Context, tx *sql.Tx, orgID, zoneID, actorID int64, source string, serialAlreadyAdvanced bool) error {
	zone, err := loadZoneTx(ctx, tx, orgID, zoneID)
	if err != nil {
		return err
	}
	records, err := loadZoneRecordsTx(ctx, tx, orgID, zoneID)
	if err != nil {
		return err
	}
	content := renderZoneMasterFile(zone, records)
	var previous string
	err = tx.QueryRowContext(ctx,
		`SELECT content FROM zone_versions WHERE zone_id = ? ORDER BY id DESC LIMIT 1`, zoneID).Scan(&previous)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	first := err == sql.ErrNoRows
	if !first && previous == content {
		return nil
	}
	if !first && !serialAlreadyAdvanced {
		zone.Serial = nextZoneSerial(zone.Serial, zone.SerialPolicy, now())
		if _, err = tx.ExecContext(ctx,
			`UPDATE zones SET serial = ?, updated_at = ? WHERE org_id = ? AND id = ?`,
			zone.Serial, database.FormatTime(now()), orgID, zoneID); err != nil {
			return err
		}
	}
	if !first {
		content = renderZoneMasterFile(zone, records)
	}
	diff := unifiedZoneDiff(previous, content)
	author := ""
	if actorID > 0 {
		author = strconv.FormatInt(actorID, 10)
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO zone_versions (zone_id, serial, content, diff, author, source, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		zoneID, zone.Serial, content, diff, author, source, database.FormatTime(now()))
	return err
}

func normalizeZoneVersionComment(comment string) string {
	comment = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return ' '
		}
		return character
	}, comment)
	return strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(comment), ";"))
}

func renderZoneMasterFile(zone model.Zone, records []model.Record) string {
	var output strings.Builder
	_, _ = fmt.Fprintf(&output, "$ORIGIN %s\n$TTL %d\n", zone.Name, zone.DefaultTTL)
	mname := zone.MName
	if strings.TrimSpace(mname) == "" {
		mname = "ns." + zone.Name
	}
	rname := zone.RName
	if strings.TrimSpace(rname) == "" {
		rname = "hostmaster." + zone.Name
	}
	soaTTL := zone.SOATTL
	if soaTTL == 0 {
		soaTTL = 3600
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
	_, _ = fmt.Fprintf(&output, "%s %d IN SOA %s %s %d %d %d %d %d",
		zone.Name, soaTTL, mname, rname, zone.Serial, refresh, retry, expire, minimumTTL)
	if comment := normalizeZoneVersionComment(zone.SOAComment); comment != "" {
		_, _ = fmt.Fprintf(&output, " ; %s", comment)
	}
	_, _ = fmt.Fprintln(&output)
	for _, record := range records {
		if strings.EqualFold(record.Type, "SOA") {
			continue
		}
		class := record.Class
		if class == "" {
			class = "IN"
		}
		_, _ = fmt.Fprintf(&output, "%s %d %s %s %s", record.Name, record.TTL, class, record.Type, record.RData)
		if comment := normalizeZoneVersionComment(record.Comment); comment != "" {
			_, _ = fmt.Fprintf(&output, " ; %s", comment)
		}
		_, _ = fmt.Fprintln(&output)
	}
	return output.String()
}

type zoneDiffLine struct {
	kind byte
	text string
}

func unifiedZoneDiff(previous, current string) string {
	oldLines := diffLines(previous)
	newLines := diffLines(current)
	if previous == current {
		return ""
	}
	const maxLCSCells = 4_000_000
	ops := make([]zoneDiffLine, 0, len(oldLines)+len(newLines))
	if int64(len(oldLines)+1)*int64(len(newLines)+1) > maxLCSCells {
		for _, line := range oldLines {
			ops = append(ops, zoneDiffLine{kind: '-', text: line})
		}
		for _, line := range newLines {
			ops = append(ops, zoneDiffLine{kind: '+', text: line})
		}
	} else {
		lcs := make([][]int, len(oldLines)+1)
		for i := range lcs {
			lcs[i] = make([]int, len(newLines)+1)
		}
		for i := len(oldLines) - 1; i >= 0; i-- {
			for j := len(newLines) - 1; j >= 0; j-- {
				if oldLines[i] == newLines[j] {
					lcs[i][j] = lcs[i+1][j+1] + 1
				} else if lcs[i+1][j] >= lcs[i][j+1] {
					lcs[i][j] = lcs[i+1][j]
				} else {
					lcs[i][j] = lcs[i][j+1]
				}
			}
		}
		i, j := 0, 0
		for i < len(oldLines) || j < len(newLines) {
			switch {
			case i < len(oldLines) && j < len(newLines) && oldLines[i] == newLines[j]:
				ops = append(ops, zoneDiffLine{kind: ' ', text: oldLines[i]})
				i++
				j++
			case i < len(oldLines) && (j == len(newLines) || lcs[i+1][j] >= lcs[i][j+1]):
				ops = append(ops, zoneDiffLine{kind: '-', text: oldLines[i]})
				i++
			default:
				ops = append(ops, zoneDiffLine{kind: '+', text: newLines[j]})
				j++
			}
		}
	}
	var output strings.Builder
	_, _ = output.WriteString("--- previous\n+++ current\n")
	oldStart, oldCount := 1, len(oldLines)
	newStart, newCount := 1, len(newLines)
	if oldCount == 0 {
		oldStart = 0
	}
	if newCount == 0 {
		newStart = 0
	}
	_, _ = fmt.Fprintf(&output, "@@ -%d,%d +%d,%d @@\n", oldStart, oldCount, newStart, newCount)
	for _, op := range ops {
		output.WriteByte(op.kind)
		output.WriteString(op.text)
		output.WriteByte('\n')
	}
	return output.String()
}

func diffLines(content string) []string {
	if content == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(content, "\n"), "\n")
}

func zoneVersionSummary(diff string) string {
	added, removed := 0, 0
	for _, line := range strings.Split(diff, "\n") {
		if len(line) == 0 || strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") || strings.HasPrefix(line, "@@") {
			continue
		}
		switch line[0] {
		case '+':
			added++
		case '-':
			removed++
		}
	}
	if removed == 0 {
		return fmt.Sprintf("%d additions", added)
	}
	if added == 0 {
		return fmt.Sprintf("%d removals", removed)
	}
	return fmt.Sprintf("%d additions, %d removals", added, removed)
}

// CreateZone stores a new unverified zone. Activation remains impossible
// until the service confirms its DNS ownership challenge.
func (s *Store) CreateZone(ctx context.Context, zone model.Zone, actorID ...int64) (model.Zone, error) {
	ts := database.FormatTime(now())
	if zone.Serial == 0 && zone.Kind != "secondary" {
		zone.Serial = initialZoneSerial(zone.SerialPolicy, now())
	}
	var id int64
	primaries, err := json.Marshal(zone.Primaries)
	if err != nil {
		return model.Zone{}, err
	}
	alsoNotify, err := json.Marshal(zone.AlsoNotify)
	if err != nil {
		return model.Zone{}, err
	}
	allowTransfer, err := json.Marshal(zone.AllowTransfer)
	if err != nil {
		return model.Zone{}, err
	}
	err = database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`INSERT INTO zones (org_id, name, kind, view, serial, serial_policy,
				soa_mname, soa_rname, refresh, retry, expire, minimum_ttl, soa_ttl, soa_comment, default_ttl,
				dnssec_enabled, nsec3, primaries, also_notify, allow_transfer, status, verification_token_hash,
				verification_token_encrypted, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)`,
			zone.OrgID, zone.Name, zone.Kind, zone.View, zone.Serial, zone.SerialPolicy,
			zone.MName, zone.RName, zone.Refresh, zone.Retry, zone.Expire,
			zone.MinimumTTL, zone.SOATTL, zone.SOAComment, zone.DefaultTTL, boolInt(zone.DNSSECEnabled),
			boolInt(zone.NSEC3), string(primaries), string(alsoNotify), string(allowTransfer), zone.VerificationTokenHash, zone.VerificationTokenEncrypted, ts, ts)
		if err != nil {
			return err
		}
		id, err = result.LastInsertId()
		if err != nil {
			return err
		}
		zone.ID = id
		zone.Status = model.VerificationPending
		zone.CreatedAt, zone.UpdatedAt = now(), now()
		return appendZoneVersionTx(ctx, tx, zone.OrgID, zone.ID, actorIDValue(actorID))
	})
	if isUniqueViolation(err) {
		return model.Zone{}, ErrConflict
	}
	if err != nil {
		return model.Zone{}, err
	}
	return s.ZoneByID(ctx, zone.OrgID, id)
}

// ImportZone stores one pending zone and all its validated records in a
// single transaction so a failed import cannot leave a partial zone behind.
func (s *Store) ImportZone(ctx context.Context, zone model.Zone, records []model.Record, actorID ...int64) (model.Zone, error) {
	ts := database.FormatTime(now())
	primaries, err := json.Marshal(zone.Primaries)
	if err != nil {
		return model.Zone{}, err
	}
	alsoNotify, err := json.Marshal(zone.AlsoNotify)
	if err != nil {
		return model.Zone{}, err
	}
	allowTransfer, err := json.Marshal(zone.AllowTransfer)
	if err != nil {
		return model.Zone{}, err
	}
	err = database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`INSERT INTO zones (org_id, name, kind, view, serial, serial_policy,
				 soa_mname, soa_rname, refresh, retry, expire, minimum_ttl, soa_ttl, soa_comment, default_ttl,
			 dnssec_enabled, nsec3, primaries, also_notify, allow_transfer, status, verification_token_hash,
			 verification_token_encrypted, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)`,
			zone.OrgID, zone.Name, zone.Kind, zone.View, zone.Serial, zone.SerialPolicy,
			zone.MName, zone.RName, zone.Refresh, zone.Retry, zone.Expire,
			zone.MinimumTTL, zone.SOATTL, zone.SOAComment, zone.DefaultTTL, boolInt(zone.DNSSECEnabled), boolInt(zone.NSEC3), string(primaries), string(alsoNotify), string(allowTransfer),
			zone.VerificationTokenHash, zone.VerificationTokenEncrypted, ts, ts)
		if err != nil {
			return err
		}
		zone.ID, err = result.LastInsertId()
		if err != nil {
			return err
		}
		zone.Status = model.VerificationPending
		zone.CreatedAt, zone.UpdatedAt = now(), now()
		for _, record := range records {
			_, err = tx.ExecContext(ctx,
				`INSERT INTO records (zone_id, name, type, class, ttl, rdata, priority,
				 weight, geo_scope, healthy, disabled, comment, created_at, updated_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				zone.ID, record.Name, record.Type, record.Class, record.TTL, record.RData,
				record.Priority, record.Weight, record.GeoScope, boolInt(record.Healthy),
				boolInt(record.Disabled), record.Comment, ts, ts)
			if err != nil {
				return err
			}
		}
		return appendZoneVersionTx(ctx, tx, zone.OrgID, zone.ID, actorIDValue(actorID))
	})
	if isUniqueViolation(err) {
		return model.Zone{}, ErrConflict
	}
	return zone, err
}

// ZoneVerificationTokenEncrypted returns the stored ciphertext for a pending
// zone, scoped to its organization.
func (s *Store) ZoneVerificationTokenEncrypted(ctx context.Context, orgID, zoneID int64) (string, error) {
	var token string
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&token) },
		`SELECT verification_token_encrypted FROM zones
		 WHERE org_id = ? AND id = ? AND status = 'pending' AND verified_at IS NULL`,
		orgID, zoneID)
	return token, notFound(err)
}

// ListOrgZones returns all zones belonging to one organization.
func (s *Store) ListOrgZones(ctx context.Context, orgID int64) ([]model.Zone, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+zoneColumns+` FROM zones WHERE org_id = ? ORDER BY name`, orgID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var zones []model.Zone
	for rows.Next() {
		zone, scanErr := scanZone(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		zones = append(zones, zone)
	}
	return zones, rows.Err()
}

// ListOrgZonesPage returns one bounded zone page and the organization total.
func (s *Store) ListOrgZonesPage(ctx context.Context, orgID int64, limit, offset int) ([]model.Zone, int, error) {
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM zones WHERE org_id = ?`, orgID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+zoneColumns+` FROM zones WHERE org_id = ? ORDER BY name LIMIT ? OFFSET ?`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	zones := make([]model.Zone, 0, limit)
	for rows.Next() {
		zone, scanErr := scanZone(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		zones = append(zones, zone)
	}
	return zones, total, rows.Err()
}

// RedirectRecords returns redirect-relevant records from active, verified
// primary zones that contain hostname. All returned rows remain org-scoped.
func (s *Store) RedirectRecords(ctx context.Context, orgID int64, hostname string) ([]model.Record, error) {
	hostname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if hostname == "" || orgID <= 0 {
		return nil, nil
	}
	zones, err := s.ListOrgZones(ctx, orgID)
	if err != nil {
		return nil, err
	}
	var result []model.Record
	for _, zone := range zones {
		zoneName := strings.TrimSuffix(strings.ToLower(zone.Name), ".")
		if zone.Kind != "primary" || zone.Status != "active" || zone.VerifiedAt == nil ||
			(hostname != zoneName && !strings.HasSuffix(hostname, "."+zoneName)) {
			continue
		}
		records, listErr := s.ListZoneRecords(ctx, orgID, zone.ID)
		if listErr != nil {
			return nil, listErr
		}
		for _, record := range records {
			if record.Disabled || !record.Healthy || (record.Type != "CNAME" && record.Type != "TXT") {
				continue
			}
			owner := strings.TrimSuffix(strings.ToLower(record.Name), ".")
			wildcardCNAME := strings.HasPrefix(owner, "*.") && strings.HasSuffix(hostname, owner[1:]) &&
				strings.Count(hostname, ".") == strings.Count(owner, ".")
			if owner == hostname || wildcardCNAME || strings.HasPrefix(owner, "_redirect.") && strings.HasSuffix(owner, "."+hostname) ||
				owner == "_redirect."+hostname || owner == "_redirect._."+hostname || strings.HasSuffix(owner, ".path."+hostname) {
				result = append(result, record)
			}
		}
	}
	return result, nil
}

// ListDNSSECMonitorZones returns active, verified primary zones that require
// parent DS consistency checks.
func (s *Store) ListDNSSECMonitorZones(ctx context.Context) ([]model.Zone, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+zoneColumns+` FROM zones
		 WHERE kind = 'primary' AND status = 'active' AND verified_at IS NOT NULL
		 AND dnssec_enabled = 1 ORDER BY org_id, name`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	zones := make([]model.Zone, 0)
	for rows.Next() {
		zone, scanErr := scanZone(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		zones = append(zones, zone)
	}
	return zones, rows.Err()
}

// ListDomainExpiryMonitorZones returns all active, verified primary zones
// whose registrable domains may have an external RDAP expiry event.
func (s *Store) ListDomainExpiryMonitorZones(ctx context.Context) ([]model.Zone, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+zoneColumns+` FROM zones
		 WHERE kind = 'primary' AND status = 'active' AND verified_at IS NOT NULL
		 ORDER BY org_id, name`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	zones := make([]model.Zone, 0)
	for rows.Next() {
		zone, scanErr := scanZone(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		zones = append(zones, zone)
	}
	return zones, rows.Err()
}

// ZoneByID scopes an identifier to its organization to prevent IDOR reads.
func (s *Store) ZoneByID(ctx context.Context, orgID, zoneID int64) (model.Zone, error) {
	var zone model.Zone
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			zone, scanErr = scanZone(row.Scan)
			return scanErr
		}, `SELECT `+zoneColumns+` FROM zones WHERE org_id = ? AND id = ?`, orgID, zoneID)
	return zone, notFound(err)
}

// RDAPZoneByName returns only an active, verified hosted zone and its public
// records for the RDAP domain representation.
func (s *Store) RDAPZoneByName(ctx context.Context, name string) (model.Zone, []model.Record, error) {
	var zone model.Zone
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		zone, scanErr = scanZone(row.Scan)
		return scanErr
	}, `SELECT `+zoneColumns+` FROM zones WHERE lower(name) = ? AND status = 'active' AND verified_at IS NOT NULL`, name)
	if err != nil {
		return model.Zone{}, nil, notFound(err)
	}
	records, err := s.ListZoneRecords(ctx, zone.OrgID, zone.ID)
	return zone, records, err
}

// RDAPNameserverExists reports whether a nameserver is delegated by an
// active, verified hosted zone.
func (s *Store) RDAPNameserverExists(ctx context.Context, name string) (bool, error) {
	var count int
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&count)
	}, `SELECT COUNT(*) FROM records r JOIN zones z ON z.id = r.zone_id
		WHERE z.status = 'active' AND z.verified_at IS NOT NULL AND upper(r.type) = 'NS'
		AND lower(r.rdata) = ?`, name)
	return count > 0, err
}

// ZoneVerificationHash reads only the hash needed to compare a DNS proof.
func (s *Store) ZoneVerificationHash(ctx context.Context, orgID, zoneID int64) (string, error) {
	var hash string
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&hash) },
		`SELECT verification_token_hash FROM zones
		 WHERE org_id = ? AND id = ? AND status = 'pending' AND verified_at IS NULL`,
		orgID, zoneID)
	return hash, notFound(err)
}

// VerifyZone atomically activates a zone and consumes its challenge.
func (s *Store) VerifyZone(ctx context.Context, orgID, zoneID int64) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE zones SET status = 'active', verified_at = ?,
		 verification_token_hash = '', verification_token_encrypted = '', updated_at = ?
		 WHERE org_id = ? AND id = ? AND status = 'pending' AND verified_at IS NULL`,
		database.FormatTime(now()), database.FormatTime(now()), orgID, zoneID)
	return affected(result, err)
}

// UpdateZone changes supported zone settings without changing org ownership.
func (s *Store) UpdateZone(ctx context.Context, zone model.Zone, actorID ...int64) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		primaries, err := json.Marshal(zone.Primaries)
		if err != nil {
			return err
		}
		alsoNotify, err := json.Marshal(zone.AlsoNotify)
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx,
			`UPDATE zones SET kind = ?, view = ?, serial_policy = ?, soa_mname = ?,
			 soa_rname = ?, refresh = ?, retry = ?, expire = ?, minimum_ttl = ?, soa_ttl = ?, soa_comment = ?,
			 default_ttl = ?, dnssec_enabled = ?, nsec3 = ?, primaries = ?, also_notify = ?, updated_at = ?
			 WHERE org_id = ? AND id = ?`,
			zone.Kind, zone.View, zone.SerialPolicy, zone.MName, zone.RName,
			zone.Refresh, zone.Retry, zone.Expire, zone.MinimumTTL, zone.SOATTL, zone.SOAComment, zone.DefaultTTL,
			boolInt(zone.DNSSECEnabled), boolInt(zone.NSEC3), string(primaries), string(alsoNotify), database.FormatTime(now()),
			zone.OrgID, zone.ID)
		if err := affected(result, err); err != nil {
			return err
		}
		return appendZoneVersionTx(ctx, tx, zone.OrgID, zone.ID, actorIDValue(actorID))
	})
}

// DeleteZone removes one zone only when it belongs to the supplied org.
func (s *Store) DeleteZone(ctx context.Context, orgID, zoneID int64) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM zones WHERE org_id = ? AND id = ?`, orgID, zoneID)
	return affected(result, err)
}

// ListZoneRecords returns records only when both zone and org scope match.
func (s *Store) ListZoneRecords(ctx context.Context, orgID, zoneID int64) ([]model.Record, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+recordColumns+` FROM records r JOIN zones z ON z.id = r.zone_id
		 WHERE z.org_id = ? AND z.id = ? ORDER BY r.name, r.type, r.id`, orgID, zoneID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var records []model.Record
	for rows.Next() {
		record, scanErr := scanRecord(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

// ListZoneRecordsPage returns one bounded org-scoped record page and total.
func (s *Store) ListZoneRecordsPage(ctx context.Context, orgID, zoneID int64, limit, offset int) ([]model.Record, int, error) {
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM records r JOIN zones z ON z.id = r.zone_id
		 WHERE z.org_id = ? AND z.id = ?`, orgID, zoneID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+recordColumns+` FROM records r JOIN zones z ON z.id = r.zone_id
		 WHERE z.org_id = ? AND z.id = ? ORDER BY r.name, r.type, r.id LIMIT ? OFFSET ?`, orgID, zoneID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	records := make([]model.Record, 0, limit)
	for rows.Next() {
		record, scanErr := scanRecord(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		records = append(records, record)
	}
	return records, total, rows.Err()
}

// RecordByID scopes a record to its zone and organization.
func (s *Store) RecordByID(ctx context.Context, orgID, zoneID, recordID int64) (model.Record, error) {
	var record model.Record
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			record, scanErr = scanRecord(row.Scan)
			return scanErr
		}, `SELECT `+recordColumns+` FROM records r JOIN zones z ON z.id = r.zone_id
		 WHERE z.org_id = ? AND z.id = ? AND r.id = ?`, orgID, zoneID, recordID)
	return record, notFound(err)
}

// CreateRecord adds one resource record to the zone.
func (s *Store) CreateRecord(ctx context.Context, record model.Record, actorID ...int64) (model.Record, error) {
	ts := database.FormatTime(now())
	var id int64
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`INSERT INTO records (zone_id, name, type, class, ttl, rdata, priority,
			 weight, geo_scope, healthy, disabled, comment, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			record.ZoneID, record.Name, record.Type, record.Class, record.TTL,
			record.RData, record.Priority, record.Weight, record.GeoScope,
			boolInt(record.Healthy), boolInt(record.Disabled), record.Comment, ts, ts)
		if err != nil {
			return err
		}
		id, err = result.LastInsertId()
		if err != nil {
			return err
		}
		return appendZoneVersionTx(ctx, tx, record.OrgID, record.ZoneID, actorIDValue(actorID))
	})
	if err != nil {
		return model.Record{}, err
	}
	return s.RecordByID(ctx, record.OrgID, record.ZoneID, id)
}

// UpdateRecord replaces the editable fields while keeping the zone foreign key.
func (s *Store) UpdateRecord(ctx context.Context, orgID int64, record model.Record, actorID ...int64) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE records SET name = ?, type = ?, class = ?, ttl = ?, rdata = ?,
			 priority = ?, weight = ?, geo_scope = ?, healthy = ?, disabled = ?,
			 comment = ?, updated_at = ? WHERE id = ? AND zone_id = ?
			 AND EXISTS (SELECT 1 FROM zones WHERE id = ? AND org_id = ?)`,
			record.Name, record.Type, record.Class, record.TTL, record.RData,
			record.Priority, record.Weight, record.GeoScope, boolInt(record.Healthy),
			boolInt(record.Disabled), record.Comment, database.FormatTime(now()),
			record.ID, record.ZoneID, record.ZoneID, orgID)
		if err := affected(result, err); err != nil {
			return err
		}
		return appendZoneVersionTx(ctx, tx, orgID, record.ZoneID, actorIDValue(actorID))
	})
}

// DeleteRecord removes one org-scoped resource record.
func (s *Store) DeleteRecord(ctx context.Context, orgID, zoneID, recordID int64, actorID ...int64) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`DELETE FROM records WHERE id = ? AND zone_id = ? AND EXISTS
			 (SELECT 1 FROM zones WHERE id = ? AND org_id = ?)`,
			recordID, zoneID, zoneID, orgID)
		if err := affected(result, err); err != nil {
			return err
		}
		return appendZoneVersionTx(ctx, tx, orgID, zoneID, actorIDValue(actorID))
	})
}

// ListZoneVersions returns a zone's immutable versions newest first.
func (s *Store) ListZoneVersions(ctx context.Context, orgID, zoneID int64) ([]model.ZoneVersion, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT v.id, v.zone_id, v.serial, v.created_at, v.diff, v.author, v.source, v.commit_ref
		 FROM zone_versions v JOIN zones z ON z.id = v.zone_id
		 WHERE z.org_id = ? AND z.id = ? ORDER BY v.id DESC`, orgID, zoneID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var versions []model.ZoneVersion
	for rows.Next() {
		var version model.ZoneVersion
		var created any
		if err := rows.Scan(&version.ID, &version.ZoneID, &version.Serial, &created,
			&version.Diff, &version.Author, &version.Source, &version.CommitRef); err != nil {
			return nil, err
		}
		version.CreatedAt = database.ScanTime(created)
		version.Summary = zoneVersionSummary(version.Diff)
		versions = append(versions, version)
	}
	return versions, rows.Err()
}

// ListZoneVersionsPage returns one bounded history page and its total.
func (s *Store) ListZoneVersionsPage(ctx context.Context, orgID, zoneID int64, limit, offset int) ([]model.ZoneVersion, int, error) {
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM zone_versions v JOIN zones z ON z.id = v.zone_id
		 WHERE z.org_id = ? AND z.id = ?`, orgID, zoneID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT v.id, v.zone_id, v.serial, v.created_at, v.diff, v.author, v.source, v.commit_ref
		 FROM zone_versions v JOIN zones z ON z.id = v.zone_id
		 WHERE z.org_id = ? AND z.id = ? ORDER BY v.id DESC LIMIT ? OFFSET ?`, orgID, zoneID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	versions := make([]model.ZoneVersion, 0, limit)
	for rows.Next() {
		var version model.ZoneVersion
		var created any
		if err := rows.Scan(&version.ID, &version.ZoneID, &version.Serial, &created,
			&version.Diff, &version.Author, &version.Source, &version.CommitRef); err != nil {
			return nil, 0, err
		}
		version.CreatedAt = database.ScanTime(created)
		version.Summary = zoneVersionSummary(version.Diff)
		versions = append(versions, version)
	}
	return versions, total, rows.Err()
}

// ZoneVersion returns one version only when its zone belongs to orgID.
func (s *Store) ZoneVersion(ctx context.Context, orgID, zoneID, versionID int64) (model.ZoneVersion, error) {
	var version model.ZoneVersion
	var created any
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			return row.Scan(&version.ID, &version.ZoneID, &version.Serial, &created,
				&version.Content, &version.Diff, &version.Author, &version.Source, &version.CommitRef)
		}, `SELECT v.id, v.zone_id, v.serial, v.created_at, v.content, v.diff,
			v.author, v.source, v.commit_ref
		 FROM zone_versions v JOIN zones z ON z.id = v.zone_id
		 WHERE z.org_id = ? AND z.id = ? AND v.id = ?`, orgID, zoneID, versionID)
	if err != nil {
		return model.ZoneVersion{}, notFound(err)
	}
	version.CreatedAt = database.ScanTime(created)
	version.Summary = zoneVersionSummary(version.Diff)
	return version, nil
}

// RestoreZoneContent applies saved BIND SOA values and records atomically,
// then appends a new version if the canonical content changed.
func (s *Store) RestoreZoneContent(ctx context.Context, zone model.Zone, records []model.Record, actorID int64) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE zones SET soa_mname = ?, soa_rname = ?, refresh = ?, retry = ?,
			 expire = ?, minimum_ttl = ?, soa_ttl = ?, soa_comment = ?, default_ttl = ?, updated_at = ?
			 WHERE org_id = ? AND id = ?`,
			zone.MName, zone.RName, zone.Refresh, zone.Retry, zone.Expire,
			zone.MinimumTTL, zone.SOATTL, zone.SOAComment, zone.DefaultTTL, database.FormatTime(now()), zone.OrgID, zone.ID)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM records WHERE zone_id = ?`, zone.ID); err != nil {
			return err
		}
		ts := database.FormatTime(now())
		for _, record := range records {
			if _, err = tx.ExecContext(ctx,
				`INSERT INTO records (zone_id, name, type, class, ttl, rdata, priority,
				 weight, geo_scope, healthy, disabled, comment, created_at, updated_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				zone.ID, record.Name, record.Type, record.Class, record.TTL, record.RData,
				record.Priority, record.Weight, record.GeoScope, boolInt(record.Healthy),
				boolInt(record.Disabled), record.Comment, ts, ts); err != nil {
				return err
			}
		}
		return appendZoneVersionTx(ctx, tx, zone.OrgID, zone.ID, actorID)
	})
}

// ReplaceSecondaryZone atomically applies an authenticated master snapshot to
// a secondary zone and appends its transfer history only when content changes.
func (s *Store) ReplaceSecondaryZone(ctx context.Context, zone model.Zone, records []model.Record) error {
	if zone.ID < 1 || zone.OrgID < 1 || zone.Kind != "secondary" {
		return errors.New("store: invalid secondary-zone snapshot")
	}
	zoneName := mdns.CanonicalName(zone.Name)
	if _, valid := mdns.IsDomainName(zoneName); !valid || zoneName == "." {
		return errors.New("store: invalid secondary-zone name")
	}
	for i := range records {
		record := &records[i]
		record.Name = mdns.CanonicalName(record.Name)
		record.Type = strings.ToUpper(strings.TrimSpace(record.Type))
		record.Class = strings.ToUpper(strings.TrimSpace(record.Class))
		if record.Class == "" {
			record.Class = "IN"
		}
		_, validOwner := mdns.IsDomainName(record.Name)
		if record.ZoneID != zone.ID || record.OrgID != zone.OrgID || record.Class != "IN" || record.Type == "SOA" ||
			!validOwner || !mdns.IsSubDomain(zoneName, record.Name) || strings.TrimSpace(record.RData) == "" {
			return errors.New("store: secondary-zone snapshot contains an invalid record")
		}
		rr, err := mdns.NewRR(fmt.Sprintf("%s %d IN %s %s", record.Name, record.TTL, record.Type, record.RData))
		if err != nil || rr.Header().Rrtype == mdns.TypeSOA || rr.Header().Rrtype == mdns.TypeOPT ||
			rr.Header().Rrtype == mdns.TypeTSIG || rr.Header().Rrtype == mdns.TypeAXFR ||
			rr.Header().Rrtype == mdns.TypeIXFR || rr.Header().Rrtype == mdns.TypeMAILA ||
			rr.Header().Rrtype == mdns.TypeMAILB || rr.Header().Rrtype == mdns.TypeANY {
			return errors.New("store: secondary-zone snapshot contains an invalid record")
		}
		record.RData = strings.TrimSpace(record.RData)
	}
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var kind, status string
		if err := tx.QueryRowContext(ctx, `SELECT kind, status FROM zones WHERE org_id = ? AND id = ?`, zone.OrgID, zone.ID).Scan(&kind, &status); err != nil {
			return notFound(err)
		}
		if kind != "secondary" || status != "active" && status != "pending" {
			return errors.New("store: zone is not a pending or active secondary")
		}
		ts := database.FormatTime(now())
		if _, err := tx.ExecContext(ctx, `UPDATE zones SET serial = ?, soa_mname = ?, soa_rname = ?, refresh = ?, retry = ?,
			expire = ?, minimum_ttl = ?, soa_ttl = ?, default_ttl = ?, updated_at = ? WHERE org_id = ? AND id = ?`,
			zone.Serial, zone.MName, zone.RName, zone.Refresh, zone.Retry, zone.Expire,
			zone.MinimumTTL, zone.SOATTL, zone.DefaultTTL, ts, zone.OrgID, zone.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM records WHERE zone_id = ?`, zone.ID); err != nil {
			return err
		}
		for _, record := range records {
			if _, err := tx.ExecContext(ctx, `INSERT INTO records (zone_id, name, type, class, ttl, rdata, priority,
				weight, geo_scope, healthy, disabled, comment, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, 0, 0, '', 1, 0, '', ?, ?)`,
				record.ZoneID, record.Name, record.Type, record.Class, record.TTL, record.RData, ts, ts); err != nil {
				return err
			}
		}
		return appendZoneVersionSourceTxWithSerial(ctx, tx, zone.OrgID, zone.ID, 0, "transfer", true)
	})
}
