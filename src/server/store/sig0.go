package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/webappsgo/redxt/src/database"
	redns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/server/model"
)

const sig0IdentityColumns = `id, org_id, signer_name, key_rr, grants, enabled, expires_at, created_at`

func scanSIG0Identity(scan func(...any) error) (model.SIG0Identity, error) {
	var identity model.SIG0Identity
	var grants string
	var enabled int
	var expiresAt, createdAt any
	if err := scan(&identity.ID, &identity.OrgID, &identity.SignerName, &identity.KeyRR,
		&grants, &enabled, &expiresAt, &createdAt); err != nil {
		return model.SIG0Identity{}, err
	}
	if !json.Valid([]byte(grants)) {
		return model.SIG0Identity{}, errors.New("store: stored SIG(0) grants are invalid JSON")
	}
	identity.Grants = json.RawMessage(grants)
	identity.Enabled = enabled != 0
	identity.ExpiresAt = timePointer(database.ScanTime(expiresAt))
	identity.CreatedAt = database.ScanTime(createdAt)
	return identity, nil
}

func (s *Store) ListSIG0Identities(ctx context.Context, orgID int64) ([]model.SIG0Identity, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+sig0IdentityColumns+` FROM sig0_identities WHERE org_id = ? ORDER BY signer_name, id`, orgID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	identities := make([]model.SIG0Identity, 0)
	for rows.Next() {
		identity, scanErr := scanSIG0Identity(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		identities = append(identities, identity)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return identities, nil
}

// ListSIG0IdentitiesPage returns one organization-scoped identity page and its total.
func (s *Store) ListSIG0IdentitiesPage(ctx context.Context, orgID int64, limit, offset int) ([]model.SIG0Identity, int, error) {
	if limit < 1 || offset < 0 {
		return nil, 0, errors.New("store: invalid SIG(0) identity page")
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM sig0_identities WHERE org_id = ?`, orgID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+sig0IdentityColumns+` FROM sig0_identities WHERE org_id = ? ORDER BY signer_name, id LIMIT ? OFFSET ?`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	identities := make([]model.SIG0Identity, 0, limit)
	for rows.Next() {
		identity, scanErr := scanSIG0Identity(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		identities = append(identities, identity)
	}
	return identities, total, rows.Err()
}

func (s *Store) SIG0IdentityByID(ctx context.Context, orgID, identityID int64) (model.SIG0Identity, error) {
	var identity model.SIG0Identity
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		identity, scanErr = scanSIG0Identity(row.Scan)
		return scanErr
	}, `SELECT `+sig0IdentityColumns+` FROM sig0_identities WHERE org_id = ? AND id = ?`, orgID, identityID)
	return identity, notFound(err)
}

func (s *Store) SIG0IdentityBySignerName(ctx context.Context, orgID int64, signerName string) (model.SIG0Identity, error) {
	var identity model.SIG0Identity
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		identity, scanErr = scanSIG0Identity(row.Scan)
		return scanErr
	}, `SELECT `+sig0IdentityColumns+` FROM sig0_identities
		WHERE org_id = ? AND lower(signer_name) = ? AND enabled = 1`, orgID, strings.ToLower(signerName))
	return identity, notFound(err)
}

func (s *Store) CreateSIG0Identity(ctx context.Context, identity model.SIG0Identity, audit model.AuditEntry) (model.SIG0Identity, error) {
	key, err := redns.ParseSIG0KeyRecord(identity.KeyRR)
	if identity.OrgID < 1 || err != nil || !json.Valid(identity.Grants) ||
		!strings.EqualFold(key.Hdr.Name, identity.SignerName) || audit.SubjectID != identity.OrgID ||
		audit.Event == "" || audit.ActorType == "" || audit.ActorID < 1 {
		return model.SIG0Identity{}, errors.New("store: invalid SIG(0) identity or audit entry")
	}
	identity.SignerName = strings.ToLower(key.Hdr.Name)
	identity.KeyRR = key.String()
	createdAt := now()
	var id int64
	err = database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO sig0_identities
			(org_id, signer_name, key_rr, grants, enabled, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, identity.OrgID, identity.SignerName, identity.KeyRR,
			string(identity.Grants), boolInt(identity.Enabled), nullTime(pointerValue(identity.ExpiresAt)), database.FormatTime(createdAt))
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
			VALUES (?, ?, ?, ?, ?, ?, ?)`, identity.OrgID, audit.Event, audit.ActorType,
			audit.ActorID, id, details, database.FormatTime(createdAt))
		return err
	})
	if err != nil {
		return model.SIG0Identity{}, err
	}
	identity.ID, identity.CreatedAt = id, createdAt
	return identity, nil
}

func (s *Store) UpdateSIG0Identity(ctx context.Context, identity model.SIG0Identity, audit model.AuditEntry) (model.SIG0Identity, error) {
	key, err := redns.ParseSIG0KeyRecord(identity.KeyRR)
	if identity.OrgID < 1 || identity.ID < 1 || err != nil || !json.Valid(identity.Grants) ||
		!strings.EqualFold(key.Hdr.Name, identity.SignerName) || audit.SubjectID != identity.OrgID ||
		audit.Event == "" || audit.ActorType == "" || audit.ActorID < 1 {
		return model.SIG0Identity{}, errors.New("store: invalid SIG(0) identity update or audit entry")
	}
	identity.SignerName = strings.ToLower(key.Hdr.Name)
	identity.KeyRR = key.String()
	changedAt := now()
	err = database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE sig0_identities SET key_rr = ?, grants = ?, enabled = ?, expires_at = ?
			WHERE org_id = ? AND id = ?`, identity.KeyRR, string(identity.Grants), boolInt(identity.Enabled),
			nullTime(pointerValue(identity.ExpiresAt)), identity.OrgID, identity.ID)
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
			VALUES (?, ?, ?, ?, ?, ?, ?)`, identity.OrgID, audit.Event, audit.ActorType,
			audit.ActorID, identity.ID, details, database.FormatTime(changedAt))
		return err
	})
	if err != nil {
		return model.SIG0Identity{}, notFound(err)
	}
	return s.SIG0IdentityByID(ctx, identity.OrgID, identity.ID)
}
