package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/webappsgo/redxt/src/database"
)

// OrgDNSPolicy is one DNS policy owned by an organization.
type OrgDNSPolicy struct {
	ID          int64           `json:"id"`
	OrgID       int64           `json:"-"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Rules       json.RawMessage `json:"rules"`
	Scope       json.RawMessage `json:"scope"`
	CreatedAt   any             `json:"created_at"`
	UpdatedAt   any             `json:"updated_at"`
}

const orgDNSPolicyColumns = `id, org_id, name, description, rules, scope, created_at, updated_at`

func scanOrgDNSPolicy(scan func(...any) error) (OrgDNSPolicy, error) {
	var item OrgDNSPolicy
	var created, updated any
	var rules, scope []byte
	err := scan(&item.ID, &item.OrgID, &item.Name, &item.Description, &rules, &scope, &created, &updated)
	if err != nil {
		return OrgDNSPolicy{}, err
	}
	item.Rules = json.RawMessage(rules)
	item.Scope = json.RawMessage(scope)
	item.CreatedAt = database.ScanTime(created)
	item.UpdatedAt = database.ScanTime(updated)
	if len(item.Rules) == 0 {
		item.Rules = json.RawMessage(`[]`)
	}
	if len(item.Scope) == 0 {
		item.Scope = json.RawMessage(`{}`)
	}
	return item, nil
}

// OrgDNSPolicies lists policies only for the requested organization.
func (s *Store) OrgDNSPolicies(ctx context.Context, orgID int64) ([]OrgDNSPolicy, error) {
	if orgID < 1 {
		return nil, ErrNotFound
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+orgDNSPolicyColumns+` FROM org_dns_policies WHERE org_id = ? ORDER BY name, id`, orgID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgDNSPolicy, 0)
	for rows.Next() {
		item, scanErr := scanOrgDNSPolicy(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// OrgDNSPoliciesPage returns one organization-scoped policy page and its total.
func (s *Store) OrgDNSPoliciesPage(ctx context.Context, orgID int64, limit, offset int) ([]OrgDNSPolicy, int, error) {
	if orgID < 1 {
		return nil, 0, ErrNotFound
	}
	if limit < 1 || offset < 0 {
		return nil, 0, errors.New("store: invalid DNS policy page")
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM org_dns_policies WHERE org_id = ?`, orgID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+orgDNSPolicyColumns+` FROM org_dns_policies WHERE org_id = ? ORDER BY name, id LIMIT ? OFFSET ?`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgDNSPolicy, 0, limit)
	for rows.Next() {
		item, scanErr := scanOrgDNSPolicy(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

// OrgDNSPolicyByID reads a policy only when it belongs to the requested org.
func (s *Store) OrgDNSPolicyByID(ctx context.Context, orgID, id int64) (OrgDNSPolicy, error) {
	if orgID < 1 || id < 1 {
		return OrgDNSPolicy{}, ErrNotFound
	}
	var item OrgDNSPolicy
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanOrgDNSPolicy(row.Scan)
		return scanErr
	}, `SELECT `+orgDNSPolicyColumns+` FROM org_dns_policies WHERE org_id = ? AND id = ?`, orgID, id)
	return item, notFound(err)
}

// CreateOrgDNSPolicy inserts a policy for one organization.
func (s *Store) CreateOrgDNSPolicy(ctx context.Context, item OrgDNSPolicy) (OrgDNSPolicy, error) {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO org_dns_policies (org_id, name, description, rules, scope, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`, item.OrgID, item.Name, item.Description, string(item.Rules), string(item.Scope),
		database.FormatTime(now()), database.FormatTime(now()))
	if isUniqueViolation(err) {
		return OrgDNSPolicy{}, ErrConflict
	}
	if err != nil {
		return OrgDNSPolicy{}, err
	}
	item.ID, err = result.LastInsertId()
	if err != nil {
		return OrgDNSPolicy{}, err
	}
	return s.OrgDNSPolicyByID(ctx, item.OrgID, item.ID)
}

// UpdateOrgDNSPolicy replaces policy metadata within the owning organization.
func (s *Store) UpdateOrgDNSPolicy(ctx context.Context, item OrgDNSPolicy) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE org_dns_policies SET name = ?, description = ?, rules = ?, scope = ?, updated_at = ?
		 WHERE org_id = ? AND id = ?`, item.Name, item.Description, string(item.Rules), string(item.Scope),
		database.FormatTime(now()), item.OrgID, item.ID)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return affected(result, err)
}

// DeleteOrgDNSPolicy removes a policy only from its owning organization.
func (s *Store) DeleteOrgDNSPolicy(ctx context.Context, orgID, id int64) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM org_dns_policies WHERE org_id = ? AND id = ?`, orgID, id)
	return affected(result, err)
}
