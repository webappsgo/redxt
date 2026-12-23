package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

const dnssecKeyColumns = `id, zone_id, previous_key_id, role, algorithm, key_tag, flags,
	public_key, private_key_encrypted, key_version, state, published_at,
	activated_at, retired_at, revoked_at, created_at`

func scanDNSSECKey(scan func(...any) error) (model.DNSSECKey, error) {
	var key model.DNSSECKey
	var algorithm, keyTag, flags int64
	var published, activated, retired, revoked, created any
	err := scan(&key.ID, &key.ZoneID, &key.PreviousKeyID, &key.Role, &algorithm, &keyTag, &flags,
		&key.PublicKey, &key.PrivateKeyEncrypted, &key.KeyVersion, &key.State,
		&published, &activated, &retired, &revoked, &created)
	if err != nil {
		return model.DNSSECKey{}, err
	}
	key.Algorithm, key.KeyTag, key.Flags = uint8(algorithm), uint16(keyTag), uint16(flags)
	key.PublishedAt = timePointer(database.ScanTime(published))
	key.ActivatedAt = timePointer(database.ScanTime(activated))
	key.RetiredAt = timePointer(database.ScanTime(retired))
	key.RevokedAt = timePointer(database.ScanTime(revoked))
	key.CreatedAt = database.ScanTime(created)
	return key, nil
}

func timePointer(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// DNSSECKeysByZone returns the full signing-key lifecycle for one zone.
// Callers must apply organization and role authorization before returning
// public metadata; the encrypted private value is for internal use only.
func (s *Store) DNSSECKeysByZone(ctx context.Context, zoneID int64) ([]model.DNSSECKey, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+dnssecKeyColumns+` FROM dnssec_keys WHERE zone_id = ? ORDER BY id`, zoneID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()

	keys := make([]model.DNSSECKey, 0)
	for rows.Next() {
		key, scanErr := scanDNSSECKey(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return keys, nil
}

// DNSSECKeysByZonePage returns one zone-scoped key page and its total.
func (s *Store) DNSSECKeysByZonePage(ctx context.Context, zoneID int64, limit, offset int) ([]model.DNSSECKey, int, error) {
	if limit < 1 || offset < 0 {
		return nil, 0, errors.New("store: invalid DNSSEC key page")
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM dnssec_keys WHERE zone_id = ?`, zoneID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+dnssecKeyColumns+` FROM dnssec_keys WHERE zone_id = ? ORDER BY id LIMIT ? OFFSET ?`, zoneID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	keys := make([]model.DNSSECKey, 0, limit)
	for rows.Next() {
		key, scanErr := scanDNSSECKey(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		keys = append(keys, key)
	}
	return keys, total, rows.Err()
}

// RecordDNSSECParentCheck stores the latest parent DS comparison and reports
// only a transition from matching to mismatching.
func (s *Store) RecordDNSSECParentCheck(ctx context.Context, orgID int64, domain string, matches bool, checkedAt time.Time) (bool, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if orgID < 1 || domain == "" {
		return false, fmt.Errorf("store: DNSSEC parent check requires an organization and domain")
	}
	if checkedAt.IsZero() {
		checkedAt = now().UTC()
	} else {
		checkedAt = checkedAt.UTC()
	}
	value := 1
	if !matches {
		value = 0
	}
	var alert bool
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var previous, enabled int
		err := tx.QueryRowContext(ctx,
			`SELECT ds_match, enabled FROM domain_monitors WHERE org_id = ? AND domain = ?`, orgID, domain,
		).Scan(&previous, &enabled)
		if err == sql.ErrNoRows {
			alert = !matches
			_, err = tx.ExecContext(ctx,
				`INSERT INTO domain_monitors (org_id, domain, ds_match, last_checked_at, enabled)
				 VALUES (?, ?, ?, ?, 1)`, orgID, domain, value, database.FormatTime(checkedAt))
			return err
		}
		if err != nil {
			return err
		}
		if enabled == 0 {
			_, err = tx.ExecContext(ctx,
				`UPDATE domain_monitors SET last_checked_at = ? WHERE org_id = ? AND domain = ?`,
				database.FormatTime(checkedAt), orgID, domain)
			return err
		}
		alert = previous != 0 && !matches
		_, err = tx.ExecContext(ctx,
			`UPDATE domain_monitors SET ds_match = ?, last_checked_at = ?, last_error = ''
			 WHERE org_id = ? AND domain = ?`, value, database.FormatTime(checkedAt), orgID, domain)
		return err
	})
	return alert, err
}

// RecordDNSSECParentCheckFailure retains the last known DS status while
// recording that the parent could not be checked.
func (s *Store) RecordDNSSECParentCheckFailure(ctx context.Context, orgID int64, domain, reason string, checkedAt time.Time) error {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if orgID < 1 || domain == "" {
		return fmt.Errorf("store: DNSSEC parent check failure requires an organization and domain")
	}
	if checkedAt.IsZero() {
		checkedAt = now().UTC()
	} else {
		checkedAt = checkedAt.UTC()
	}
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO domain_monitors (org_id, domain, last_checked_at, last_error, enabled)
		 VALUES (?, ?, ?, ?, 1)
		 ON CONFLICT(org_id, domain) DO UPDATE SET
		 last_checked_at = excluded.last_checked_at, last_error = excluded.last_error`,
		orgID, domain, database.FormatTime(checkedAt), reason)
	return err
}

// RecordDNSSECSignatureExpiry stores the earliest observed SOA signature
// expiry and reports only the transition into the configured alert window.
func (s *Store) RecordDNSSECSignatureExpiry(ctx context.Context, orgID int64, domain string, expiresAt, checkedAt time.Time, alertBefore time.Duration) (bool, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if orgID < 1 || domain == "" || expiresAt.IsZero() || alertBefore <= 0 {
		return false, fmt.Errorf("store: DNSSEC signature check requires an organization, domain, expiry, and alert window")
	}
	if checkedAt.IsZero() {
		checkedAt = now().UTC()
	} else {
		checkedAt = checkedAt.UTC()
	}
	expiresAt = expiresAt.UTC()
	var alert bool
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var alertedValue any
		var enabled int
		err := tx.QueryRowContext(ctx,
			`SELECT rrsig_alerted_expiry, enabled FROM domain_monitors WHERE org_id = ? AND domain = ?`, orgID, domain,
		).Scan(&alertedValue, &enabled)
		if err == sql.ErrNoRows {
			alert = !expiresAt.After(checkedAt.Add(alertBefore))
			var alertExpiry any
			if alert {
				alertExpiry = database.FormatTime(expiresAt)
			}
			_, err = tx.ExecContext(ctx,
				`INSERT INTO domain_monitors (org_id, domain, rrsig_expires_at, rrsig_alerted_expiry, last_checked_at, enabled)
				 VALUES (?, ?, ?, ?, ?, 1)`, orgID, domain, database.FormatTime(expiresAt), alertExpiry, database.FormatTime(checkedAt))
			return err
		}
		if err != nil {
			return err
		}
		if enabled == 0 {
			_, err := tx.ExecContext(ctx,
				`UPDATE domain_monitors SET last_checked_at = ? WHERE org_id = ? AND domain = ?`,
				database.FormatTime(checkedAt), orgID, domain)
			return err
		}
		alertedExpiry := database.ScanTime(alertedValue)
		alert = !expiresAt.After(checkedAt.Add(alertBefore)) && !alertedExpiry.Equal(expiresAt)
		_, err = tx.ExecContext(ctx,
			`UPDATE domain_monitors SET rrsig_expires_at = ?,
			 rrsig_alerted_expiry = CASE WHEN ? THEN ? ELSE rrsig_alerted_expiry END,
			 rrsig_last_error = '', last_checked_at = ?
			 WHERE org_id = ? AND domain = ?`,
			database.FormatTime(expiresAt), alert, database.FormatTime(expiresAt), database.FormatTime(checkedAt), orgID, domain)
		return err
	})
	return alert, err
}

// RecordDNSSECSignatureFailure stores a signature-lookup error without
// changing the last known RRSIG expiry or parent DS result.
func (s *Store) RecordDNSSECSignatureFailure(ctx context.Context, orgID int64, domain, reason string, checkedAt time.Time) error {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if orgID < 1 || domain == "" {
		return fmt.Errorf("store: DNSSEC signature failure requires an organization and domain")
	}
	if checkedAt.IsZero() {
		checkedAt = now().UTC()
	} else {
		checkedAt = checkedAt.UTC()
	}
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO domain_monitors (org_id, domain, last_checked_at, rrsig_last_error, enabled)
		 VALUES (?, ?, ?, ?, 1)
		 ON CONFLICT(org_id, domain) DO UPDATE SET
		 last_checked_at = excluded.last_checked_at, rrsig_last_error = excluded.rrsig_last_error`,
		orgID, domain, database.FormatTime(checkedAt), reason)
	return err
}

// RecordRDAPExpiry stores the registry's current expiry and reports only once
// for each expiry date that enters the configured warning window.
func (s *Store) RecordRDAPExpiry(ctx context.Context, orgID int64, domain string, expiresAt, checkedAt time.Time, alertBefore time.Duration) (bool, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if orgID < 1 || domain == "" || expiresAt.IsZero() || alertBefore <= 0 {
		return false, fmt.Errorf("store: RDAP expiry check requires an organization, domain, expiry, and alert window")
	}
	if checkedAt.IsZero() {
		checkedAt = now().UTC()
	} else {
		checkedAt = checkedAt.UTC()
	}
	expiresAt = expiresAt.UTC()
	var alert bool
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var alertedValue any
		var enabled int
		err := tx.QueryRowContext(ctx,
			`SELECT rdap_alerted_expiry, enabled FROM domain_monitors WHERE org_id = ? AND domain = ?`, orgID, domain,
		).Scan(&alertedValue, &enabled)
		if err == sql.ErrNoRows {
			alert = !expiresAt.After(checkedAt.Add(alertBefore))
			var alertExpiry any
			if alert {
				alertExpiry = database.FormatTime(expiresAt)
			}
			_, err = tx.ExecContext(ctx,
				`INSERT INTO domain_monitors (org_id, domain, rdap_expires_at, rdap_alerted_expiry, rdap_last_checked_at, last_checked_at, enabled)
				 VALUES (?, ?, ?, ?, ?, ?, 1)`, orgID, domain, database.FormatTime(expiresAt), alertExpiry, database.FormatTime(checkedAt), database.FormatTime(checkedAt))
			return err
		}
		if err != nil {
			return err
		}
		if enabled == 0 {
			_, err := tx.ExecContext(ctx,
				`UPDATE domain_monitors SET rdap_last_checked_at = ?, last_checked_at = ? WHERE org_id = ? AND domain = ?`,
				database.FormatTime(checkedAt), database.FormatTime(checkedAt), orgID, domain)
			return err
		}
		alertedExpiry := database.ScanTime(alertedValue)
		alert = !expiresAt.After(checkedAt.Add(alertBefore)) && !alertedExpiry.Equal(expiresAt)
		_, err = tx.ExecContext(ctx,
			`UPDATE domain_monitors SET rdap_expires_at = ?, rdap_last_checked_at = ?,
			 rdap_alerted_expiry = CASE WHEN ? THEN ? ELSE rdap_alerted_expiry END,
			 rdap_last_error = '', last_checked_at = ? WHERE org_id = ? AND domain = ?`,
			database.FormatTime(expiresAt), database.FormatTime(checkedAt), alert, database.FormatTime(expiresAt), database.FormatTime(checkedAt), orgID, domain)
		return err
	})
	return alert, err
}

// RecordRDAPFailure records a monitoring gap without changing the last known
// registration expiry or DNSSEC state.
func (s *Store) RecordRDAPFailure(ctx context.Context, orgID int64, domain, reason string, checkedAt time.Time) (bool, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if orgID < 1 || domain == "" {
		return false, fmt.Errorf("store: RDAP failure requires an organization and domain")
	}
	if checkedAt.IsZero() {
		checkedAt = now().UTC()
	} else {
		checkedAt = checkedAt.UTC()
	}
	var alert bool
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var previous string
		var enabled int
		err := tx.QueryRowContext(ctx,
			`SELECT rdap_last_error, enabled FROM domain_monitors WHERE org_id = ? AND domain = ?`, orgID, domain,
		).Scan(&previous, &enabled)
		if err == sql.ErrNoRows {
			alert = true
			_, err = tx.ExecContext(ctx,
				`INSERT INTO domain_monitors (org_id, domain, rdap_last_checked_at, last_checked_at, rdap_last_error, enabled)
			 VALUES (?, ?, ?, ?, ?, 1)`, orgID, domain, database.FormatTime(checkedAt), database.FormatTime(checkedAt), reason)
			return err
		}
		if err != nil {
			return err
		}
		alert = enabled != 0 && previous == ""
		_, err = tx.ExecContext(ctx,
			`UPDATE domain_monitors SET rdap_last_checked_at = ?, last_checked_at = ?, rdap_last_error = ?
			 WHERE org_id = ? AND domain = ?`, database.FormatTime(checkedAt), database.FormatTime(checkedAt), reason, orgID, domain)
		return err
	})
	return alert, err
}

// RDAPCheckDue reports whether a domain needs a registry lookup. Failed
// lookups retry on the next task run; successful checks are cached per domain.
func (s *Store) RDAPCheckDue(ctx context.Context, orgID int64, domain string, checkedAt time.Time, interval time.Duration) (bool, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if orgID < 1 || domain == "" || interval <= 0 {
		return false, fmt.Errorf("store: RDAP due check requires an organization, domain, and interval")
	}
	var enabled int
	var lastChecked any
	var lastError string
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&enabled, &lastChecked, &lastError) },
		`SELECT enabled, rdap_last_checked_at, rdap_last_error FROM domain_monitors WHERE org_id = ? AND domain = ?`, orgID, domain)
	if err == sql.ErrNoRows {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if enabled == 0 {
		return false, nil
	}
	if strings.TrimSpace(lastError) != "" {
		return true, nil
	}
	last := database.ScanTime(lastChecked)
	if last.IsZero() {
		return true, nil
	}
	if checkedAt.IsZero() {
		checkedAt = now().UTC()
	} else {
		checkedAt = checkedAt.UTC()
	}
	return !checkedAt.Before(last.Add(interval)), nil
}

// DNSSECKeyByID reads one key within its zone, preventing a caller from
// accidentally resolving a key identifier outside the authorized zone.
func (s *Store) DNSSECKeyByID(ctx context.Context, zoneID, keyID int64) (model.DNSSECKey, error) {
	var key model.DNSSECKey
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			key, scanErr = scanDNSSECKey(row.Scan)
			return scanErr
		}, `SELECT `+dnssecKeyColumns+` FROM dnssec_keys WHERE zone_id = ? AND id = ?`, zoneID, keyID)
	return key, notFound(err)
}

// CreateDNSSECKey stores an encrypted signing key and its audit row
// atomically, so a successful sensitive operation is never unaudited.
func (s *Store) CreateDNSSECKey(ctx context.Context, key model.DNSSECKey, audit model.AuditEntry) (model.DNSSECKey, error) {
	if key.ZoneID < 1 || key.KeyVersion < 1 || key.PublicKey == "" ||
		!strings.HasPrefix(key.PrivateKeyEncrypted, fmt.Sprintf("v%d:", key.KeyVersion)) {
		return model.DNSSECKey{}, fmt.Errorf("store: DNSSEC key requires a zone, encryption version, and key material")
	}
	if audit.SubjectID < 1 || audit.Event == "" || audit.ActorType == "" || audit.ActorID < 1 {
		return model.DNSSECKey{}, fmt.Errorf("store: DNSSEC key audit entry requires an org, event, actor type, and actor")
	}
	createdAt := now()
	ts := database.FormatTime(createdAt)
	if key.PublishedAt == nil && key.State == "published" {
		key.PublishedAt = &createdAt
	}
	if key.ActivatedAt == nil && key.State == "active" {
		key.ActivatedAt = &createdAt
	}
	if key.RetiredAt == nil && key.State == "retired" {
		key.RetiredAt = &createdAt
	}
	if key.RevokedAt == nil && key.State == "revoked" {
		key.RevokedAt = &createdAt
	}
	insertKey := func(exec func(context.Context, string, ...any) (sql.Result, error)) (int64, error) {
		result, err := exec(ctx,
			`INSERT INTO dnssec_keys (zone_id, previous_key_id, role, algorithm, key_tag, flags,
				public_key, private_key_encrypted, key_version, state, published_at,
				activated_at, retired_at, revoked_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			key.ZoneID, key.PreviousKeyID, key.Role, key.Algorithm, key.KeyTag, key.Flags, key.PublicKey,
			key.PrivateKeyEncrypted, key.KeyVersion, key.State, nullTime(pointerValue(key.PublishedAt)),
			nullTime(pointerValue(key.ActivatedAt)), nullTime(pointerValue(key.RetiredAt)),
			nullTime(pointerValue(key.RevokedAt)), ts)
		if err != nil {
			return 0, err
		}
		return result.LastInsertId()
	}
	var id int64
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var insertErr error
		id, insertErr = insertKey(tx.ExecContext)
		if insertErr != nil {
			return insertErr
		}
		details := audit.Details
		if details == "" {
			details = "{}"
		}
		_, insertErr = tx.ExecContext(ctx,
			`INSERT INTO organization_audit (org_id, event, actor_type, actor_id,
			 target_id, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			audit.SubjectID, audit.Event, audit.ActorType, nullInt(audit.ActorID),
			nullInt(id), details, ts)
		return insertErr
	})
	if err != nil {
		return model.DNSSECKey{}, err
	}
	key.ID, key.CreatedAt = id, createdAt
	return key, nil
}

// UpdateDNSSECKeyState advances the persisted lifecycle state and records
// the time at which the selected state was entered.
func (s *Store) UpdateDNSSECKeyState(ctx context.Context, zoneID, keyID int64, state string, audit model.AuditEntry) (model.DNSSECKey, error) {
	if state != "published" && state != "active" && state != "retired" && state != "revoked" {
		return model.DNSSECKey{}, fmt.Errorf("store: invalid DNSSEC key state %q", state)
	}
	if audit.SubjectID < 1 || audit.Event != EventDNSSECKeyStateChanged || audit.ActorType == "" || audit.ActorID < 1 {
		return model.DNSSECKey{}, fmt.Errorf("store: DNSSEC key state audit entry requires an org, event, actor type, and actor")
	}
	stamp := database.FormatTime(now())
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE dnssec_keys SET state = ?,
			 published_at = CASE WHEN ? = 'published' THEN COALESCE(published_at, ?) ELSE published_at END,
			 activated_at = CASE WHEN ? = 'active' THEN COALESCE(activated_at, ?) ELSE activated_at END,
			 retired_at = CASE WHEN ? = 'retired' THEN COALESCE(retired_at, ?) ELSE retired_at END,
			 revoked_at = CASE WHEN ? = 'revoked' THEN COALESCE(revoked_at, ?) ELSE revoked_at END
			 WHERE zone_id = ? AND id = ?
			 AND EXISTS (SELECT 1 FROM zones WHERE zones.id = dnssec_keys.zone_id AND zones.org_id = ?)`,
			state, state, stamp, state, stamp, state, stamp, state, stamp, zoneID, keyID, audit.SubjectID)
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows == 0 {
			return ErrNotFound
		}
		details := audit.Details
		if details == "" {
			details = "{}"
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO organization_audit (org_id, event, actor_type, actor_id,
			 target_id, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			audit.SubjectID, audit.Event, audit.ActorType, audit.ActorID, keyID, details, stamp)
		return err
	})
	if err != nil {
		return model.DNSSECKey{}, err
	}
	return s.DNSSECKeyByID(ctx, zoneID, keyID)
}

// AdvanceDNSSECZSKRollovers activates prepublished ZSKs after the zone TTL and
// retires each predecessor atomically; its public DNSKEY remains published
// through the signature and RR cache grace period.
func (s *Store) AdvanceDNSSECZSKRollovers(ctx context.Context, checkedAt time.Time) (int, error) {
	if checkedAt.IsZero() {
		checkedAt = now()
	}
	type rollover struct {
		keyID, zoneID, previousID, orgID int64
		state                            string
		publishedAt                      time.Time
		defaultTTL, soaTTL, maxRecordTTL int64
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex, `
		SELECT replacement.id, replacement.zone_id, replacement.previous_key_id,
			replacement.state, replacement.published_at, zone.org_id, zone.default_ttl, zone.soa_ttl,
			(SELECT COALESCE(MAX(records.ttl), 0) FROM records WHERE records.zone_id = zone.id)
		FROM dnssec_keys AS replacement
		JOIN dnssec_keys AS previous ON previous.id = replacement.previous_key_id
			AND previous.zone_id = replacement.zone_id AND previous.role = 'zsk'
		JOIN zones AS zone ON zone.id = replacement.zone_id
		WHERE replacement.role = 'zsk' AND replacement.state = 'published'
			AND previous.state = 'active' AND zone.kind = 'primary'
			AND zone.status = 'active' AND zone.dnssec_enabled = 1
		ORDER BY replacement.id`)
	if err != nil {
		return 0, database.HandleQueryError(err)
	}
	var candidates []rollover
	for rows.Next() {
		var item rollover
		var published any
		if err := rows.Scan(&item.keyID, &item.zoneID, &item.previousID, &item.state,
			&published, &item.orgID, &item.defaultTTL,
			&item.soaTTL, &item.maxRecordTTL); err != nil {
			_ = rows.Close()
			cancel()
			return 0, database.HandleQueryError(err)
		}
		item.publishedAt = database.ScanTime(published)
		candidates = append(candidates, item)
	}
	queryErr := rows.Err()
	closeErr := rows.Close()
	cancel()
	if queryErr != nil {
		return 0, database.HandleQueryError(queryErr)
	}
	if closeErr != nil {
		return 0, database.HandleQueryError(closeErr)
	}
	changed := 0
	for _, item := range candidates {
		publishTTL := maxTTL(item.defaultTTL, item.soaTTL, item.maxRecordTTL)
		if publishTTL < 1 {
			publishTTL = 3600
		}
		if !item.publishedAt.IsZero() && !checkedAt.Before(item.publishedAt.Add(time.Duration(publishTTL)*time.Second)) {
			updated, err := s.advanceDNSSECZSKState(ctx, item.keyID, item.zoneID, item.previousID, item.orgID, checkedAt)
			if err != nil {
				return changed, err
			}
			if updated {
				changed += 2
			}
		}
	}
	return changed, nil
}

// AdvanceDNSSECKSKRollovers activates a replacement after its DS appears at
// the parent and retires its predecessor only after that DS disappears.
func (s *Store) AdvanceDNSSECKSKRollovers(ctx context.Context, zoneID int64, parentDSKeys map[int64]bool, checkedAt time.Time) (int, error) {
	if zoneID < 1 {
		return 0, errors.New("store: DNSSEC rollover requires a zone")
	}
	if checkedAt.IsZero() {
		checkedAt = now().UTC()
	} else {
		checkedAt = checkedAt.UTC()
	}
	keys, err := s.DNSSECKeysByZone(ctx, zoneID)
	if err != nil {
		return 0, database.HandleQueryError(err)
	}
	byID := make(map[int64]model.DNSSECKey, len(keys))
	for _, key := range keys {
		byID[key.ID] = key
	}
	var orgID int64
	var active bool
	err = s.db.QueryRowContext(ctx, `SELECT org_id, kind = 'primary' AND status = 'active' AND dnssec_enabled = 1 FROM zones WHERE id = ?`, zoneID).Scan(&orgID, &active)
	if err != nil {
		return 0, database.HandleQueryError(err)
	}
	if !active || orgID < 1 {
		return 0, nil
	}
	changed := 0
	stamp := database.FormatTime(checkedAt)
	for _, replacement := range keys {
		role := strings.ToLower(replacement.Role)
		if (role != "ksk" && role != "csk") || replacement.PreviousKeyID < 1 ||
			(replacement.State != "published" && replacement.State != "active") || !parentDSKeys[replacement.ID] {
			continue
		}
		previous, ok := byID[replacement.PreviousKeyID]
		if !ok || previous.ZoneID != zoneID || strings.ToLower(previous.Role) != role {
			continue
		}
		activated, retired := false, false
		err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
			if replacement.State == "published" {
				result, err := tx.ExecContext(ctx, `UPDATE dnssec_keys SET state = 'active',
					activated_at = COALESCE(activated_at, ?) WHERE id = ? AND zone_id = ?
					AND previous_key_id = ? AND role = ? AND state = 'published'`,
					stamp, replacement.ID, zoneID, previous.ID, role)
				if err != nil {
					return err
				}
				rows, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if rows == 0 {
					return nil
				}
				activated = true
			}
			if !parentDSKeys[previous.ID] && previous.State == "active" {
				result, err := tx.ExecContext(ctx, `UPDATE dnssec_keys SET state = 'retired',
					retired_at = COALESCE(retired_at, ?) WHERE id = ? AND zone_id = ? AND role = ? AND state = 'active'`,
					stamp, previous.ID, zoneID, role)
				if err != nil {
					return err
				}
				rows, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if rows != 1 {
					return errors.New("store: DNSSEC rollover predecessor is no longer active")
				}
				retired = true
			}
			for _, transition := range []struct {
				keyID int64
				state string
				set   bool
			}{{replacement.ID, "active", activated}, {previous.ID, "retired", retired}} {
				if !transition.set {
					continue
				}
				_, err := tx.ExecContext(ctx, `INSERT INTO organization_audit (org_id, event, actor_type,
					actor_id, target_id, details, created_at) VALUES (?, ?, ?, NULL, ?, ?, ?)`,
					orgID, EventDNSSECKeyStateChanged, model.ActorSystem, transition.keyID,
					fmt.Sprintf(`{"zone_id":%d,"key_id":%d,"state":%q,"source":"parent_ds"}`, zoneID, transition.keyID, transition.state), stamp)
				if err != nil {
					return err
				}
				changed++
			}
			return nil
		})
		if err != nil {
			return changed, err
		}
	}
	return changed, nil
}

func (s *Store) advanceDNSSECZSKState(ctx context.Context, keyID, zoneID, previousID, orgID int64, changedAt time.Time) (bool, error) {
	stamp := database.FormatTime(changedAt)
	updated := false
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE dnssec_keys SET state = 'active',
			activated_at = COALESCE(activated_at, ?) WHERE id = ? AND zone_id = ?
			AND state = 'published' AND previous_key_id = ? AND EXISTS (
				SELECT 1 FROM dnssec_keys AS previous WHERE previous.id = ?
				AND previous.zone_id = ? AND previous.role = 'zsk' AND previous.state = 'active')`,
			stamp, keyID, zoneID, previousID, previousID, zoneID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return nil
		}
		result, err = tx.ExecContext(ctx, `UPDATE dnssec_keys SET state = 'retired',
			retired_at = COALESCE(retired_at, ?) WHERE id = ? AND zone_id = ? AND state = 'active'`,
			stamp, previousID, zoneID)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return errors.New("store: ZSK rollover predecessor is no longer active")
		}
		updated = true
		_, err = tx.ExecContext(ctx, `INSERT INTO organization_audit (org_id, event, actor_type,
			actor_id, target_id, details, created_at) VALUES (?, ?, ?, NULL, ?, ?, ?)`,
			orgID, EventDNSSECKeyStateChanged, model.ActorSystem, keyID,
			fmt.Sprintf(`{"zone_id":%d,"key_id":%d,"state":"active"}`, zoneID, keyID), stamp)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO organization_audit (org_id, event, actor_type,
			actor_id, target_id, details, created_at) VALUES (?, ?, ?, NULL, ?, ?, ?)`,
			orgID, EventDNSSECKeyStateChanged, model.ActorSystem, previousID,
			fmt.Sprintf(`{"zone_id":%d,"key_id":%d,"state":"retired"}`, zoneID, previousID), stamp)
		return err
	})
	return updated, err
}

func maxTTL(values ...int64) int64 {
	var maximum int64
	for _, value := range values {
		if value > maximum {
			maximum = value
		}
	}
	return maximum
}

func pointerValue(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}
