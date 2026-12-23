package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

const tsigKeyColumns = `id, org_id, name, algorithm, secret_encrypted, key_version,
	grants, acme_only, deprecated, expires_at, last_used_at, created_at`

func scanTSIGKey(scan func(...any) error) (model.TSIGKey, error) {
	var key model.TSIGKey
	var grants string
	var acmeOnly, deprecated int
	var expiresAt, lastUsedAt, createdAt any
	if err := scan(&key.ID, &key.OrgID, &key.Name, &key.Algorithm, &key.SecretEncrypted, &key.KeyVersion,
		&grants, &acmeOnly, &deprecated, &expiresAt, &lastUsedAt, &createdAt); err != nil {
		return model.TSIGKey{}, err
	}
	if !json.Valid([]byte(grants)) {
		return model.TSIGKey{}, errors.New("store: stored TSIG grants are invalid JSON")
	}
	key.Grants = json.RawMessage(grants)
	key.ACMEOnly, key.Deprecated = acmeOnly != 0, deprecated != 0
	key.ExpiresAt = timePointer(database.ScanTime(expiresAt))
	key.LastUsedAt = timePointer(database.ScanTime(lastUsedAt))
	key.CreatedAt = database.ScanTime(createdAt)
	return key, nil
}

// ListTSIGKeys returns only rows owned by the selected organization.
func (s *Store) ListTSIGKeys(ctx context.Context, orgID int64) ([]model.TSIGKey, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+tsigKeyColumns+` FROM tsig_keys WHERE org_id = ? ORDER BY id`, orgID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	keys := make([]model.TSIGKey, 0)
	for rows.Next() {
		key, scanErr := scanTSIGKey(rows.Scan)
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

// ListTSIGKeysPage returns one organization-scoped key page and its total.
func (s *Store) ListTSIGKeysPage(ctx context.Context, orgID int64, limit, offset int) ([]model.TSIGKey, int, error) {
	if limit < 1 || offset < 0 {
		return nil, 0, errors.New("store: invalid TSIG key page")
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM tsig_keys WHERE org_id = ?`, orgID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+tsigKeyColumns+` FROM tsig_keys WHERE org_id = ? ORDER BY id LIMIT ? OFFSET ?`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	keys := make([]model.TSIGKey, 0, limit)
	for rows.Next() {
		key, scanErr := scanTSIGKey(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		keys = append(keys, key)
	}
	return keys, total, rows.Err()
}

// TSIGKeyByID reads one key within its organization; cross-org IDs are
// indistinguishable from missing IDs.
func (s *Store) TSIGKeyByID(ctx context.Context, orgID, keyID int64) (model.TSIGKey, error) {
	var key model.TSIGKey
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		key, scanErr = scanTSIGKey(row.Scan)
		return scanErr
	}, `SELECT `+tsigKeyColumns+` FROM tsig_keys WHERE org_id = ? AND id = ?`, orgID, keyID)
	return key, notFound(err)
}

// CreateTSIGKey stores encrypted credential material and its org audit event
// atomically. Callers validate the grants and authorize the actor first.
func (s *Store) CreateTSIGKey(ctx context.Context, key model.TSIGKey, audit model.AuditEntry) (model.TSIGKey, error) {
	if key.OrgID < 1 || strings.TrimSpace(key.Name) == "" || key.Algorithm == "" || key.KeyVersion < 1 ||
		!strings.HasPrefix(key.SecretEncrypted, fmt.Sprintf("v%d:", key.KeyVersion)) {
		return model.TSIGKey{}, errors.New("store: TSIG key requires an organization, name, algorithm, and encrypted secret")
	}
	if len(key.Grants) == 0 {
		key.Grants = json.RawMessage("[]")
	}
	if !json.Valid(key.Grants) {
		return model.TSIGKey{}, errors.New("store: TSIG grants must be valid JSON")
	}
	if audit.SubjectID != key.OrgID || audit.Event == "" || audit.ActorType == "" || audit.ActorID < 1 {
		return model.TSIGKey{}, errors.New("store: TSIG audit entry requires the owning organization and actor")
	}
	createdAt := now()
	var id int64
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO tsig_keys
			(org_id, name, algorithm, secret_encrypted, key_version, grants, acme_only, deprecated, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, key.OrgID, strings.TrimSpace(key.Name), key.Algorithm,
			key.SecretEncrypted, key.KeyVersion, string(key.Grants), boolInt(key.ACMEOnly), boolInt(key.Deprecated),
			nullTime(pointerValue(key.ExpiresAt)), database.FormatTime(createdAt))
		if err != nil {
			if isUniqueViolation(err) {
				return ErrConflict
			}
			return err
		}
		id, err = result.LastInsertId()
		if err != nil {
			return err
		}
		details := audit.Details
		if details == "" {
			details = "{}"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO organization_audit
			(org_id, event, actor_type, actor_id, target_id, details, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, key.OrgID, audit.Event, audit.ActorType, audit.ActorID,
			id, details, database.FormatTime(createdAt))
		return err
	})
	if err != nil {
		return model.TSIGKey{}, err
	}
	key.ID, key.Name, key.CreatedAt = id, strings.TrimSpace(key.Name), createdAt
	key.SecretEncrypted = ""
	return key, nil
}

// UpdateTSIGKey changes grants or lifecycle fields and records the operation
// in the same transaction. SecretEncrypted is optional and means rotation.
func (s *Store) UpdateTSIGKey(ctx context.Context, key model.TSIGKey, audit model.AuditEntry) (model.TSIGKey, error) {
	if key.OrgID < 1 || key.ID < 1 || !json.Valid(key.Grants) || audit.SubjectID != key.OrgID ||
		audit.Event == "" || audit.ActorType == "" || audit.ActorID < 1 {
		return model.TSIGKey{}, errors.New("store: invalid TSIG update or audit entry")
	}
	if key.SecretEncrypted != "" && (key.KeyVersion < 1 || !strings.HasPrefix(key.SecretEncrypted, fmt.Sprintf("v%d:", key.KeyVersion))) {
		return model.TSIGKey{}, errors.New("store: rotated TSIG secret must be encrypted")
	}
	changedAt := now()
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE tsig_keys SET grants = ?, deprecated = ?, expires_at = ?,
			secret_encrypted = CASE WHEN ? = '' THEN secret_encrypted ELSE ? END,
			key_version = CASE WHEN ? = 0 THEN key_version ELSE ? END
			WHERE org_id = ? AND id = ?`, string(key.Grants), boolInt(key.Deprecated), nullTime(pointerValue(key.ExpiresAt)),
			key.SecretEncrypted, key.SecretEncrypted, key.KeyVersion, key.KeyVersion, key.OrgID, key.ID)
		if err != nil {
			return err
		}
		if err := affected(result, nil); err != nil {
			return err
		}
		details := audit.Details
		if details == "" {
			details = "{}"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO organization_audit
			(org_id, event, actor_type, actor_id, target_id, details, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, key.OrgID, audit.Event, audit.ActorType, audit.ActorID,
			key.ID, details, database.FormatTime(changedAt))
		return err
	})
	if err != nil {
		return model.TSIGKey{}, notFound(err)
	}
	key.SecretEncrypted = ""
	return s.TSIGKeyByID(ctx, key.OrgID, key.ID)
}

// DeleteTSIGKey revokes a key by removing its signing material and recording
// the revocation in the owning organization's append-only audit log.
func (s *Store) DeleteTSIGKey(ctx context.Context, orgID, keyID int64, audit model.AuditEntry) error {
	if orgID < 1 || keyID < 1 || audit.SubjectID != orgID || audit.Event == "" || audit.ActorType == "" || audit.ActorID < 1 {
		return errors.New("store: invalid TSIG revocation or audit entry")
	}
	createdAt := now()
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM tsig_keys WHERE org_id = ? AND id = ?`, orgID, keyID)
		if err != nil {
			return err
		}
		if err := affected(result, nil); err != nil {
			return err
		}
		details := audit.Details
		if details == "" {
			details = "{}"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO organization_audit
			(org_id, event, actor_type, actor_id, target_id, details, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, orgID, audit.Event, audit.ActorType, audit.ActorID,
			keyID, details, database.FormatTime(createdAt))
		return err
	})
}
