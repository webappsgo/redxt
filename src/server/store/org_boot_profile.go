package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// OrgBootProfile selects one published boot asset for an organization.
type OrgBootProfile struct {
	ID            int64           `json:"id"`
	OrgID         int64           `json:"org_id"`
	Name          string          `json:"name"`
	AssetID       int64           `json:"asset_id"`
	Architecture  string          `json:"architecture"`
	Firmware      string          `json:"firmware"`
	BootSelection json.RawMessage `json:"boot_selection"`
	AccessPolicy  json.RawMessage `json:"access_policy"`
	Enabled       bool            `json:"enabled"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

const orgBootProfileColumns = `id, org_id, name, asset_id, architecture, firmware, boot_selection, access_policy, enabled, created_at, updated_at`

func scanOrgBootProfile(scan func(...any) error) (OrgBootProfile, error) {
	var item OrgBootProfile
	var selection, policy []byte
	var enabled int
	var created, updated any
	err := scan(&item.ID, &item.OrgID, &item.Name, &item.AssetID, &item.Architecture, &item.Firmware,
		&selection, &policy, &enabled, &created, &updated)
	if err != nil {
		return OrgBootProfile{}, err
	}
	item.BootSelection, item.AccessPolicy = rawOrEmptyObject(selection), rawOrEmptyObject(policy)
	item.Enabled = enabled != 0
	item.CreatedAt, item.UpdatedAt = database.ScanTime(created), database.ScanTime(updated)
	return item, nil
}

// ListOrgBootProfiles returns one organization's enabled profiles and total count.
func (s *Store) ListOrgBootProfiles(ctx context.Context, orgID int64, limit, offset int) ([]OrgBootProfile, int, error) {
	if orgID < 1 {
		return nil, 0, ErrNotFound
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&total)
	}, `SELECT COUNT(*) FROM org_boot_profiles WHERE org_id = ? AND enabled = 1`, orgID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+orgBootProfileColumns+` FROM org_boot_profiles WHERE org_id = ? AND enabled = 1 ORDER BY name, id LIMIT ? OFFSET ?`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgBootProfile, 0)
	for rows.Next() {
		item, scanErr := scanOrgBootProfile(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

// OrgBootProfile returns a profile only when it belongs to the organization.
func (s *Store) OrgBootProfile(ctx context.Context, orgID, profileID int64) (OrgBootProfile, error) {
	if orgID < 1 || profileID < 1 {
		return OrgBootProfile{}, ErrNotFound
	}
	var item OrgBootProfile
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanOrgBootProfile(row.Scan)
		return scanErr
	}, `SELECT `+orgBootProfileColumns+` FROM org_boot_profiles WHERE org_id = ? AND id = ? AND enabled = 1`, orgID, profileID)
	return item, notFound(err)
}

// OrgBootProfileForDelivery returns an enabled profile by its public ID.
// Access policy is evaluated by the service before the asset is delivered.
func (s *Store) OrgBootProfileForDelivery(ctx context.Context, profileID int64) (OrgBootProfile, error) {
	if profileID < 1 {
		return OrgBootProfile{}, ErrNotFound
	}
	var item OrgBootProfile
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanOrgBootProfile(row.Scan)
		return scanErr
	}, `SELECT `+orgBootProfileColumns+` FROM org_boot_profiles WHERE id = ? AND enabled = 1`, profileID)
	return item, notFound(err)
}

// CreateOrgBootProfile inserts one organization-owned profile.
func (s *Store) CreateOrgBootProfile(ctx context.Context, item OrgBootProfile) (OrgBootProfile, error) {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO org_boot_profiles (org_id, name, asset_id, architecture, firmware, boot_selection, access_policy, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		item.OrgID, item.Name, item.AssetID, item.Architecture, item.Firmware, jsonObjectOrDefault(item.BootSelection), jsonObjectOrDefault(item.AccessPolicy), database.FormatTime(time.Now().UTC()), database.FormatTime(time.Now().UTC()))
	if err != nil {
		return OrgBootProfile{}, err
	}
	item.ID, err = result.LastInsertId()
	if err != nil {
		return OrgBootProfile{}, err
	}
	return s.OrgBootProfile(ctx, item.OrgID, item.ID)
}

// UpdateOrgBootProfile replaces one organization's profile settings.
func (s *Store) UpdateOrgBootProfile(ctx context.Context, item OrgBootProfile) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE org_boot_profiles SET name = ?, asset_id = ?, architecture = ?, firmware = ?, boot_selection = ?, access_policy = ?, updated_at = ? WHERE org_id = ? AND id = ? AND enabled = 1`,
		item.Name, item.AssetID, item.Architecture, item.Firmware, jsonObjectOrDefault(item.BootSelection), jsonObjectOrDefault(item.AccessPolicy), database.FormatTime(time.Now().UTC()), item.OrgID, item.ID)
	return affected(result, err)
}

// DeleteOrgBootProfile removes a profile only when no DHCP scope references it.
func (s *Store) DeleteOrgBootProfile(ctx context.Context, orgID, profileID int64) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM org_boot_profiles WHERE org_id = ? AND id = ? AND enabled = 1 AND NOT EXISTS (SELECT 1 FROM org_dhcp_scopes WHERE org_id = ? AND boot_profile_id = ?)`,
		orgID, profileID, orgID, profileID)
	if err != nil {
		return err
	}
	if count, countErr := result.RowsAffected(); countErr != nil {
		return countErr
	} else if count == 0 {
		var exists bool
		if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&exists) },
			`SELECT EXISTS(SELECT 1 FROM org_boot_profiles WHERE org_id = ? AND id = ? AND enabled = 1)`, orgID, profileID); err != nil {
			return err
		}
		if exists {
			return ErrConflict
		}
		return ErrNotFound
	}
	return nil
}
