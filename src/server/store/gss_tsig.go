package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

const gssTSIGIdentityColumns = `id, org_id, principal, realm, grants, enabled, created_at`

func scanGSSTSIGIdentity(scan func(...any) error) (model.GSSTSIGIdentity, error) {
	var identity model.GSSTSIGIdentity
	var grants string
	var enabled int
	var createdAt any
	if err := scan(&identity.ID, &identity.OrgID, &identity.Principal, &identity.Realm, &grants, &enabled, &createdAt); err != nil {
		return model.GSSTSIGIdentity{}, err
	}
	if !json.Valid([]byte(grants)) {
		return model.GSSTSIGIdentity{}, errors.New("store: stored GSS-TSIG grants are invalid JSON")
	}
	identity.Grants = json.RawMessage(grants)
	identity.Enabled = enabled != 0
	identity.CreatedAt = database.ScanTime(createdAt)
	return identity, nil
}

// ListGSSTSIGIdentities returns only identities owned by the selected organization.
func (s *Store) ListGSSTSIGIdentities(ctx context.Context, orgID int64) ([]model.GSSTSIGIdentity, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+gssTSIGIdentityColumns+` FROM gss_tsig_identities WHERE org_id = ? ORDER BY principal, id`, orgID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	identities := make([]model.GSSTSIGIdentity, 0)
	for rows.Next() {
		identity, scanErr := scanGSSTSIGIdentity(rows.Scan)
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

// ListGSSTSIGIdentitiesPage returns one organization-scoped identity page and its total.
func (s *Store) ListGSSTSIGIdentitiesPage(ctx context.Context, orgID int64, limit, offset int) ([]model.GSSTSIGIdentity, int, error) {
	if limit < 1 || offset < 0 {
		return nil, 0, errors.New("store: invalid GSS-TSIG identity page")
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM gss_tsig_identities WHERE org_id = ?`, orgID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+gssTSIGIdentityColumns+` FROM gss_tsig_identities WHERE org_id = ? ORDER BY principal, id LIMIT ? OFFSET ?`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	identities := make([]model.GSSTSIGIdentity, 0, limit)
	for rows.Next() {
		identity, scanErr := scanGSSTSIGIdentity(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		identities = append(identities, identity)
	}
	return identities, total, rows.Err()
}

// GSSTSIGIdentityByID reads one identity within its organization.
func (s *Store) GSSTSIGIdentityByID(ctx context.Context, orgID, identityID int64) (model.GSSTSIGIdentity, error) {
	var identity model.GSSTSIGIdentity
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		identity, scanErr = scanGSSTSIGIdentity(row.Scan)
		return scanErr
	}, `SELECT `+gssTSIGIdentityColumns+` FROM gss_tsig_identities WHERE org_id = ? AND id = ?`, orgID, identityID)
	return identity, notFound(err)
}

// GSSTSIGIdentityByPrincipal resolves an identity only within the zone's organization.
func (s *Store) GSSTSIGIdentityByPrincipal(ctx context.Context, orgID int64, principal string) (model.GSSTSIGIdentity, error) {
	var identity model.GSSTSIGIdentity
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		identity, scanErr = scanGSSTSIGIdentity(row.Scan)
		return scanErr
	}, `SELECT `+gssTSIGIdentityColumns+` FROM gss_tsig_identities WHERE org_id = ? AND principal = ? AND enabled = 1`, orgID, principal)
	return identity, notFound(err)
}

// GSSTSIGIdentityByPeerName matches the Kerberos principal returned by GSS-API
// against identities stored as either a full principal or principal plus realm.
func (s *Store) GSSTSIGIdentityByPeerName(ctx context.Context, orgID int64, peerName string) (model.GSSTSIGIdentity, error) {
	peerName = strings.TrimSpace(peerName)
	principal, realm, hasRealm := "", "", false
	if separator := strings.LastIndexByte(peerName, '@'); separator >= 0 {
		principal, realm, hasRealm = peerName[:separator], peerName[separator+1:], true
	}
	if peerName == "" || !hasRealm || principal == "" || realm == "" || strings.Contains(realm, "@") {
		return model.GSSTSIGIdentity{}, ErrNotFound
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+gssTSIGIdentityColumns+` FROM gss_tsig_identities
		 WHERE org_id = ? AND enabled = 1 AND LOWER(realm) = LOWER(?) ORDER BY id`, orgID, realm)
	if err != nil {
		return model.GSSTSIGIdentity{}, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var matched model.GSSTSIGIdentity
	for rows.Next() {
		identity, scanErr := scanGSSTSIGIdentity(rows.Scan)
		if scanErr != nil {
			return model.GSSTSIGIdentity{}, scanErr
		}
		configuredPrincipal := identity.Principal
		if separator := strings.LastIndexByte(configuredPrincipal, '@'); separator >= 0 {
			configuredRealm := configuredPrincipal[separator+1:]
			if configuredRealm == "" || !strings.EqualFold(configuredRealm, realm) {
				continue
			}
			configuredPrincipal = configuredPrincipal[:separator]
		}
		if configuredPrincipal != principal {
			continue
		}
		if matched.ID != 0 {
			return model.GSSTSIGIdentity{}, ErrConflict
		}
		matched = identity
	}
	if err := rows.Err(); err != nil {
		return model.GSSTSIGIdentity{}, err
	}
	if matched.ID == 0 {
		return model.GSSTSIGIdentity{}, ErrNotFound
	}
	return matched, nil
}

func validGSSTSIGIdentityName(principal, realm string) bool {
	principal, realm = strings.TrimSpace(principal), strings.TrimSpace(realm)
	if principal == "" || realm == "" {
		return false
	}
	if separator := strings.LastIndexByte(principal, '@'); separator >= 0 {
		return separator > 0 && strings.EqualFold(principal[separator+1:], realm)
	}
	return true
}

// CreateGSSTSIGIdentity stores scoped grants and their audit event atomically.
func (s *Store) CreateGSSTSIGIdentity(ctx context.Context, identity model.GSSTSIGIdentity, audit model.AuditEntry) (model.GSSTSIGIdentity, error) {
	if identity.OrgID < 1 || !validGSSTSIGIdentityName(identity.Principal, identity.Realm) || !json.Valid(identity.Grants) ||
		audit.SubjectID != identity.OrgID || audit.Event == "" || audit.ActorType == "" || audit.ActorID < 1 {
		return model.GSSTSIGIdentity{}, errors.New("store: invalid GSS-TSIG identity or audit entry")
	}
	createdAt := now()
	var id int64
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO gss_tsig_identities
			(org_id, principal, realm, grants, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
			identity.OrgID, strings.TrimSpace(identity.Principal), strings.TrimSpace(identity.Realm),
			string(identity.Grants), boolInt(identity.Enabled), database.FormatTime(createdAt))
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
		return model.GSSTSIGIdentity{}, err
	}
	identity.ID, identity.Principal, identity.Realm, identity.CreatedAt = id, strings.TrimSpace(identity.Principal), strings.TrimSpace(identity.Realm), createdAt
	return identity, nil
}

// UpdateGSSTSIGIdentity changes grants or active state and records the change atomically.
func (s *Store) UpdateGSSTSIGIdentity(ctx context.Context, identity model.GSSTSIGIdentity, audit model.AuditEntry) (model.GSSTSIGIdentity, error) {
	if identity.OrgID < 1 || identity.ID < 1 || !validGSSTSIGIdentityName(identity.Principal, identity.Realm) || !json.Valid(identity.Grants) || audit.SubjectID != identity.OrgID ||
		audit.Event == "" || audit.ActorType == "" || audit.ActorID < 1 {
		return model.GSSTSIGIdentity{}, errors.New("store: invalid GSS-TSIG identity update or audit entry")
	}
	changedAt := now()
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE gss_tsig_identities SET realm = ?, grants = ?, enabled = ?
			WHERE org_id = ? AND id = ?`, strings.TrimSpace(identity.Realm), string(identity.Grants),
			boolInt(identity.Enabled), identity.OrgID, identity.ID)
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
		return model.GSSTSIGIdentity{}, notFound(err)
	}
	return s.GSSTSIGIdentityByID(ctx, identity.OrgID, identity.ID)
}
