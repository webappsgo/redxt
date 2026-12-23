package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// OrgBlocklist is the organization-visible metadata for one subscribed feed.
// Feed contents and parser internals are intentionally kept out of API data.
type OrgBlocklist struct {
	ID          int64           `json:"id"`
	OrgID       int64           `json:"-"`
	URL         string          `json:"url"`
	Type        string          `json:"type"`
	Format      string          `json:"format"`
	PolicyScope json.RawMessage `json:"policy_scope"`
	Enabled     bool            `json:"enabled"`
	EntryCount  int             `json:"entry_count"`
	LastStatus  string          `json:"last_status"`
	LastGoodAt  *time.Time      `json:"last_good_at,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

const orgBlocklistColumns = `id, org_id, url, type, format, policy_scope, enabled,
	entry_count, last_status, last_good_at, created_at, updated_at`

func scanOrgBlocklist(scan func(...any) error) (OrgBlocklist, error) {
	var item OrgBlocklist
	var enabled int
	var lastGood any
	var created, updated any
	var policyScope []byte
	err := scan(&item.ID, &item.OrgID, &item.URL, &item.Type, &item.Format, &policyScope,
		&enabled, &item.EntryCount, &item.LastStatus, &lastGood, &created, &updated)
	if err != nil {
		return OrgBlocklist{}, err
	}
	item.PolicyScope = json.RawMessage(policyScope)
	item.Enabled = enabled != 0
	item.CreatedAt = database.ScanTime(created)
	item.UpdatedAt = database.ScanTime(updated)
	if lastGood != nil {
		lastGoodAt := database.ScanTime(lastGood)
		item.LastGoodAt = &lastGoodAt
	}
	if len(item.PolicyScope) == 0 {
		item.PolicyScope = json.RawMessage(`{}`)
	}
	return item, nil
}

// OrgBlocklists lists only feeds owned by the organization.
func (s *Store) OrgBlocklists(ctx context.Context, orgID int64) ([]OrgBlocklist, error) {
	if orgID < 1 {
		return nil, ErrNotFound
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+orgBlocklistColumns+` FROM org_blocklists WHERE org_id = ? ORDER BY id`, orgID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgBlocklist, 0)
	for rows.Next() {
		item, scanErr := scanOrgBlocklist(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// OrgBlocklistsPage returns one organization-scoped feed page and its total.
func (s *Store) OrgBlocklistsPage(ctx context.Context, orgID int64, limit, offset int) ([]OrgBlocklist, int, error) {
	if orgID < 1 {
		return nil, 0, ErrNotFound
	}
	if limit < 1 || offset < 0 {
		return nil, 0, errors.New("store: invalid blocklist page")
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM org_blocklists WHERE org_id = ?`, orgID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+orgBlocklistColumns+` FROM org_blocklists WHERE org_id = ? ORDER BY id LIMIT ? OFFSET ?`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgBlocklist, 0, limit)
	for rows.Next() {
		item, scanErr := scanOrgBlocklist(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

// OrgBlocklistByID reads a feed only when it belongs to the requested org.
func (s *Store) OrgBlocklistByID(ctx context.Context, orgID, listID int64) (OrgBlocklist, error) {
	if orgID < 1 || listID < 1 {
		return OrgBlocklist{}, ErrNotFound
	}
	var item OrgBlocklist
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanOrgBlocklist(row.Scan)
		return scanErr
	}, `SELECT `+orgBlocklistColumns+` FROM org_blocklists WHERE org_id = ? AND id = ?`, orgID, listID)
	return item, notFound(err)
}

// CreateOrgBlocklist inserts a feed subscription for one organization.
func (s *Store) CreateOrgBlocklist(ctx context.Context, item OrgBlocklist) (OrgBlocklist, error) {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO org_blocklists (org_id, url, type, format, policy_scope, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, item.OrgID, item.URL, item.Type, item.Format, string(item.PolicyScope),
		boolInt(item.Enabled), database.FormatTime(now()), database.FormatTime(now()))
	if err != nil {
		return OrgBlocklist{}, err
	}
	item.ID, err = result.LastInsertId()
	if err != nil {
		return OrgBlocklist{}, err
	}
	return s.OrgBlocklistByID(ctx, item.OrgID, item.ID)
}

// UpdateOrgBlocklist changes only feed subscription settings within its org.
func (s *Store) UpdateOrgBlocklist(ctx context.Context, item OrgBlocklist) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE org_blocklists SET url = ?, type = ?, format = ?, policy_scope = ?, enabled = ?, updated_at = ?
		 WHERE org_id = ? AND id = ?`, item.URL, item.Type, item.Format, string(item.PolicyScope),
		boolInt(item.Enabled), database.FormatTime(now()), item.OrgID, item.ID)
	return affected(result, err)
}

// DeleteOrgBlocklist removes only a subscription owned by the organization.
func (s *Store) DeleteOrgBlocklist(ctx context.Context, orgID, listID int64) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM org_blocklists WHERE org_id = ? AND id = ?`, orgID, listID)
	return affected(result, err)
}
