package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

const dnssecKeyColumns = `id, zone_id, role, algorithm, key_tag, flags,
	public_key, private_key_encrypted, key_version, state, published_at,
	activated_at, retired_at, revoked_at, created_at`

func scanDNSSECKey(scan func(...any) error) (model.DNSSECKey, error) {
	var key model.DNSSECKey
	var algorithm, keyTag, flags int64
	var published, activated, retired, revoked, created any
	err := scan(&key.ID, &key.ZoneID, &key.Role, &algorithm, &keyTag, &flags,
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
			`INSERT INTO dnssec_keys (zone_id, role, algorithm, key_tag, flags,
				public_key, private_key_encrypted, key_version, state, published_at,
				activated_at, retired_at, revoked_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			key.ZoneID, key.Role, key.Algorithm, key.KeyTag, key.Flags, key.PublicKey,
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
func (s *Store) UpdateDNSSECKeyState(ctx context.Context, zoneID, keyID int64, state string) (model.DNSSECKey, error) {
	if state != "published" && state != "active" && state != "retired" && state != "revoked" {
		return model.DNSSECKey{}, fmt.Errorf("store: invalid DNSSEC key state %q", state)
	}
	now := database.FormatTime(now())
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE dnssec_keys SET state = ?,
			published_at = CASE WHEN ? = 'published' THEN COALESCE(published_at, ?) ELSE published_at END,
			activated_at = CASE WHEN ? = 'active' THEN COALESCE(activated_at, ?) ELSE activated_at END,
			retired_at = CASE WHEN ? = 'retired' THEN COALESCE(retired_at, ?) ELSE retired_at END,
			revoked_at = CASE WHEN ? = 'revoked' THEN COALESCE(revoked_at, ?) ELSE revoked_at END
		 WHERE zone_id = ? AND id = ?`,
		state, state, now, state, now, state, now, state, now, zoneID, keyID)
	if err != nil {
		return model.DNSSECKey{}, err
	}
	return s.DNSSECKeyByID(ctx, zoneID, keyID)
}

func pointerValue(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}
