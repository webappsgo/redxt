package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// OrgDHCPScope is the organization-owned configuration for one DHCP subnet.
type OrgDHCPScope struct {
	ID                int64           `json:"id"`
	OrgID             int64           `json:"org_id"`
	Family            string          `json:"family"`
	Subnet            string          `json:"subnet"`
	PoolStart         string          `json:"pool_start"`
	PoolEnd           string          `json:"pool_end"`
	ServerAssignments json.RawMessage `json:"server_assignments"`
	Relay             json.RawMessage `json:"relay"`
	ClientOptions     json.RawMessage `json:"client_options"`
	DNSUpdatePolicy   json.RawMessage `json:"dns_update_policy"`
	BootProfileID     *int64          `json:"boot_profile_id,omitempty"`
	Enabled           bool            `json:"enabled"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

// OrgDHCPReservation binds a client identifier to an address in one scope.
type OrgDHCPReservation struct {
	ID               int64           `json:"id"`
	OrgID            int64           `json:"org_id"`
	ScopeID          int64           `json:"scope_id"`
	ClientIdentifier string          `json:"client_identifier"`
	Address          string          `json:"address"`
	Settings         json.RawMessage `json:"settings"`
	Enabled          bool            `json:"enabled"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

// OrgDHCPLease is an organization-owned address lease and its current state.
type OrgDHCPLease struct {
	ID               int64      `json:"id"`
	OrgID            int64      `json:"org_id"`
	ScopeID          int64      `json:"scope_id"`
	ReservationID    *int64     `json:"reservation_id,omitempty"`
	ClientIdentifier string     `json:"client_identifier"`
	Address          string     `json:"address"`
	Hostname         string     `json:"hostname"`
	State            string     `json:"state"`
	StartsAt         time.Time  `json:"starts_at"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

const orgDHCPScopeColumns = `id, org_id, family, subnet, pool_start, pool_end, server_assignments, relay, client_options, dns_update_policy, boot_profile_id, enabled, created_at, updated_at`
const orgDHCPReservationColumns = `id, org_id, scope_id, client_identifier, address, settings, enabled, created_at, updated_at`
const orgDHCPLeaseColumns = `id, org_id, scope_id, reservation_id, client_identifier, address, hostname, state, starts_at, expires_at, updated_at`

func scanOrgDHCPScope(scan func(...any) error) (OrgDHCPScope, error) {
	var item OrgDHCPScope
	var serverAssignments, relay, options, policy []byte
	var profileID sql.NullInt64
	var enabled int
	var created, updated any
	err := scan(&item.ID, &item.OrgID, &item.Family, &item.Subnet, &item.PoolStart, &item.PoolEnd,
		&serverAssignments, &relay, &options, &policy, &profileID, &enabled, &created, &updated)
	if err != nil {
		return OrgDHCPScope{}, err
	}
	item.ServerAssignments = rawOrEmptyArray(serverAssignments)
	item.Relay = rawOrEmptyObject(relay)
	item.ClientOptions = rawOrEmptyObject(options)
	item.DNSUpdatePolicy = rawOrEmptyObject(policy)
	if profileID.Valid {
		item.BootProfileID = &profileID.Int64
	}
	item.Enabled = enabled != 0
	item.CreatedAt, item.UpdatedAt = database.ScanTime(created), database.ScanTime(updated)
	return item, nil
}

func scanOrgDHCPReservation(scan func(...any) error) (OrgDHCPReservation, error) {
	var item OrgDHCPReservation
	var settings []byte
	var enabled int
	var created, updated any
	err := scan(&item.ID, &item.OrgID, &item.ScopeID, &item.ClientIdentifier, &item.Address,
		&settings, &enabled, &created, &updated)
	if err != nil {
		return OrgDHCPReservation{}, err
	}
	item.Settings = rawOrEmptyObject(settings)
	item.Enabled = enabled != 0
	item.CreatedAt, item.UpdatedAt = database.ScanTime(created), database.ScanTime(updated)
	return item, nil
}

func scanOrgDHCPLease(scan func(...any) error) (OrgDHCPLease, error) {
	var item OrgDHCPLease
	var reservationID sql.NullInt64
	var starts, expires, updated any
	err := scan(&item.ID, &item.OrgID, &item.ScopeID, &reservationID, &item.ClientIdentifier,
		&item.Address, &item.Hostname, &item.State, &starts, &expires, &updated)
	if err != nil {
		return OrgDHCPLease{}, err
	}
	if reservationID.Valid {
		item.ReservationID = &reservationID.Int64
	}
	item.StartsAt = database.ScanTime(starts)
	if expires != nil {
		value := database.ScanTime(expires)
		item.ExpiresAt = &value
	}
	item.UpdatedAt = database.ScanTime(updated)
	return item, nil
}

func rawOrEmptyObject(value []byte) json.RawMessage {
	if len(value) == 0 {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(value)
}

func rawOrEmptyArray(value []byte) json.RawMessage {
	if len(value) == 0 {
		return json.RawMessage(`[]`)
	}
	return json.RawMessage(value)
}

func jsonObjectOrDefault(value json.RawMessage) string {
	if len(value) == 0 {
		return `{}`
	}
	return string(value)
}

func jsonArrayOrDefault(value json.RawMessage) string {
	if len(value) == 0 {
		return `[]`
	}
	return string(value)
}

// ListOrgDHCPScope returns one organization's DHCP scopes and total count.
func (s *Store) ListOrgDHCPScope(ctx context.Context, orgID int64, limit, offset int) ([]OrgDHCPScope, int, error) {
	if orgID < 1 {
		return nil, 0, ErrNotFound
	}
	var total int
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&total)
	}, `SELECT COUNT(*) FROM org_dhcp_scopes WHERE org_id = ? AND enabled = 1`, orgID)
	if err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+orgDHCPScopeColumns+` FROM org_dhcp_scopes WHERE org_id = ? AND enabled = 1 ORDER BY subnet, id LIMIT ? OFFSET ?`,
		orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgDHCPScope, 0)
	for rows.Next() {
		item, scanErr := scanOrgDHCPScope(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

// OrgDHCPScope reads a scope only when it belongs to the requested organization.
func (s *Store) OrgDHCPScope(ctx context.Context, orgID, scopeID int64) (OrgDHCPScope, error) {
	if orgID < 1 || scopeID < 1 {
		return OrgDHCPScope{}, ErrNotFound
	}
	var item OrgDHCPScope
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanOrgDHCPScope(row.Scan)
		return scanErr
	}, `SELECT `+orgDHCPScopeColumns+` FROM org_dhcp_scopes WHERE org_id = ? AND id = ? AND enabled = 1`, orgID, scopeID)
	return item, notFound(err)
}

// CreateOrgDHCPScope inserts a scope owned by one organization.
func (s *Store) CreateOrgDHCPScope(ctx context.Context, item OrgDHCPScope) (OrgDHCPScope, error) {
	if item.OrgID < 1 {
		return OrgDHCPScope{}, ErrNotFound
	}
	now := database.FormatTime(time.Now().UTC())
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO org_dhcp_scopes (org_id, family, subnet, pool_start, pool_end, server_assignments, relay, client_options, dns_update_policy, boot_profile_id, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.OrgID, item.Family, item.Subnet, item.PoolStart, item.PoolEnd,
		jsonArrayOrDefault(item.ServerAssignments),
		jsonObjectOrDefault(item.Relay), jsonObjectOrDefault(item.ClientOptions), jsonObjectOrDefault(item.DNSUpdatePolicy),
		item.BootProfileID, 1, now, now)
	if isUniqueViolation(err) {
		return OrgDHCPScope{}, ErrConflict
	}
	if err != nil {
		return OrgDHCPScope{}, err
	}
	item.ID, err = result.LastInsertId()
	if err != nil {
		return OrgDHCPScope{}, err
	}
	return s.OrgDHCPScope(ctx, item.OrgID, item.ID)
}

// UpdateOrgDHCPScope replaces the configuration of an enabled org-owned scope.
func (s *Store) UpdateOrgDHCPScope(ctx context.Context, item OrgDHCPScope) error {
	if item.OrgID < 1 || item.ID < 1 {
		return ErrNotFound
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE org_dhcp_scopes SET family = ?, subnet = ?, pool_start = ?, pool_end = ?, server_assignments = ?, relay = ?, client_options = ?, dns_update_policy = ?, boot_profile_id = ?, updated_at = ?
		 WHERE org_id = ? AND id = ? AND enabled = 1`,
		item.Family, item.Subnet, item.PoolStart, item.PoolEnd, jsonArrayOrDefault(item.ServerAssignments), jsonObjectOrDefault(item.Relay),
		jsonObjectOrDefault(item.ClientOptions), jsonObjectOrDefault(item.DNSUpdatePolicy), item.BootProfileID,
		database.FormatTime(time.Now().UTC()), item.OrgID, item.ID)
	return affected(result, err)
}

// DeleteOrgDHCPScope disables a scope without deleting its lease history.
func (s *Store) DeleteOrgDHCPScope(ctx context.Context, orgID, scopeID int64) error {
	if orgID < 1 || scopeID < 1 {
		return ErrNotFound
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE org_dhcp_scopes SET enabled = 0, updated_at = ?
		 WHERE org_id = ? AND id = ? AND enabled = 1
		 AND NOT EXISTS (SELECT 1 FROM org_dhcp_leases WHERE org_id = ? AND scope_id = ? AND state IN ('offered', 'active', 'renewing', 'rebinding') AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP))`,
		database.FormatTime(time.Now().UTC()), orgID, scopeID, orgID, scopeID)
	if err != nil {
		return err
	}
	if count, countErr := result.RowsAffected(); countErr != nil {
		return countErr
	} else if count == 0 {
		return s.dhcpScopeDeleteFailure(ctx, orgID, scopeID)
	}
	return nil
}

// ListOrgDHCPReservations lists one page of reservations in an organization-owned scope.
func (s *Store) ListOrgDHCPReservations(ctx context.Context, orgID, scopeID int64, limit, offset int) ([]OrgDHCPReservation, int, error) {
	if orgID < 1 || scopeID < 1 {
		return nil, 0, ErrNotFound
	}
	var total int
	err := database.QueryRowContext(ctx, s.db, database.TimeoutReport, func(row *sql.Row) error {
		return row.Scan(&total)
	}, `SELECT COUNT(*) FROM org_dhcp_reservations WHERE org_id = ? AND scope_id = ? AND enabled = 1`, orgID, scopeID)
	if err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+orgDHCPReservationColumns+` FROM org_dhcp_reservations WHERE org_id = ? AND scope_id = ? AND enabled = 1 ORDER BY address, id LIMIT ? OFFSET ?`, orgID, scopeID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgDHCPReservation, 0)
	for rows.Next() {
		item, scanErr := scanOrgDHCPReservation(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

// OrgDHCPReservation reads a reservation only from its owning org and scope.
func (s *Store) OrgDHCPReservation(ctx context.Context, orgID, scopeID, reservationID int64) (OrgDHCPReservation, error) {
	if orgID < 1 || scopeID < 1 || reservationID < 1 {
		return OrgDHCPReservation{}, ErrNotFound
	}
	var item OrgDHCPReservation
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanOrgDHCPReservation(row.Scan)
		return scanErr
	}, `SELECT `+orgDHCPReservationColumns+` FROM org_dhcp_reservations WHERE org_id = ? AND scope_id = ? AND id = ? AND enabled = 1`,
		orgID, scopeID, reservationID)
	return item, notFound(err)
}

// CreateOrgDHCPReservation inserts a reservation under the given organization and scope.
func (s *Store) CreateOrgDHCPReservation(ctx context.Context, item OrgDHCPReservation) (OrgDHCPReservation, error) {
	if item.OrgID < 1 || item.ScopeID < 1 {
		return OrgDHCPReservation{}, ErrNotFound
	}
	now := database.FormatTime(time.Now().UTC())
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO org_dhcp_reservations (org_id, scope_id, client_identifier, address, settings, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		item.OrgID, item.ScopeID, item.ClientIdentifier, item.Address, jsonObjectOrDefault(item.Settings), 1, now, now)
	if isUniqueViolation(err) {
		return OrgDHCPReservation{}, ErrConflict
	}
	if err != nil {
		return OrgDHCPReservation{}, err
	}
	item.ID, err = result.LastInsertId()
	if err != nil {
		return OrgDHCPReservation{}, err
	}
	return s.OrgDHCPReservation(ctx, item.OrgID, item.ScopeID, item.ID)
}

// UpdateOrgDHCPReservation changes an org-owned reservation in its scope.
func (s *Store) UpdateOrgDHCPReservation(ctx context.Context, item OrgDHCPReservation) error {
	if item.OrgID < 1 || item.ScopeID < 1 || item.ID < 1 {
		return ErrNotFound
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE org_dhcp_reservations SET client_identifier = ?, address = ?, settings = ?, updated_at = ?
		 WHERE org_id = ? AND scope_id = ? AND id = ? AND enabled = 1`,
		item.ClientIdentifier, item.Address, jsonObjectOrDefault(item.Settings), database.FormatTime(time.Now().UTC()),
		item.OrgID, item.ScopeID, item.ID)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return affected(result, err)
}

// DeleteOrgDHCPReservation disables an org-owned reservation without losing lease references.
func (s *Store) DeleteOrgDHCPReservation(ctx context.Context, orgID, scopeID, reservationID int64) error {
	if orgID < 1 || scopeID < 1 || reservationID < 1 {
		return ErrNotFound
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE org_dhcp_reservations SET enabled = 0, updated_at = ? WHERE org_id = ? AND scope_id = ? AND id = ? AND enabled = 1
		 AND NOT EXISTS (SELECT 1 FROM org_dhcp_leases WHERE org_id = ? AND reservation_id = ? AND state IN ('offered', 'active', 'renewing', 'rebinding') AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP))`,
		database.FormatTime(time.Now().UTC()), orgID, scopeID, reservationID, orgID, reservationID)
	if err != nil {
		return err
	}
	if count, countErr := result.RowsAffected(); countErr != nil {
		return countErr
	} else if count == 0 {
		return s.dhcpReservationDeleteFailure(ctx, orgID, scopeID, reservationID)
	}
	return nil
}

func (s *Store) dhcpScopeDeleteFailure(ctx context.Context, orgID, scopeID int64) error {
	var enabled int
	var active bool
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&enabled, &active)
	}, `SELECT enabled, EXISTS(SELECT 1 FROM org_dhcp_leases WHERE org_id = ? AND scope_id = ? AND state IN ('offered', 'active', 'renewing', 'rebinding') AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP))
	 FROM org_dhcp_scopes WHERE org_id = ? AND id = ?`, orgID, scopeID, orgID, scopeID)
	if err != nil {
		return notFound(err)
	}
	if enabled == 0 {
		return ErrNotFound
	}
	if active {
		return ErrConflict
	}
	return ErrNotFound
}

func (s *Store) dhcpReservationDeleteFailure(ctx context.Context, orgID, scopeID, reservationID int64) error {
	var enabled int
	var active bool
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&enabled, &active)
	}, `SELECT enabled, EXISTS(SELECT 1 FROM org_dhcp_leases WHERE org_id = ? AND reservation_id = ? AND state IN ('offered', 'active', 'renewing', 'rebinding') AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP))
	 FROM org_dhcp_reservations WHERE org_id = ? AND scope_id = ? AND id = ?`, orgID, reservationID, orgID, scopeID, reservationID)
	if err != nil {
		return notFound(err)
	}
	if enabled == 0 {
		return ErrNotFound
	}
	if active {
		return ErrConflict
	}
	return ErrNotFound
}

// ListOrgDHCPLeases lists only the requested organization's leases, optionally narrowed by scope and state.
func (s *Store) ListOrgDHCPLeases(ctx context.Context, orgID, scopeID int64, state string, limit, offset int) ([]OrgDHCPLease, int, error) {
	if orgID < 1 {
		return nil, 0, ErrNotFound
	}
	where := `org_id = ? AND (? = 0 OR scope_id = ?) AND (? = '' OR state = ?)`
	args := []any{orgID, scopeID, scopeID, state, state}
	var total int
	err := database.QueryRowContext(ctx, s.db, database.TimeoutReport, func(row *sql.Row) error {
		return row.Scan(&total)
	}, `SELECT COUNT(*) FROM org_dhcp_leases WHERE `+where, args...)
	if err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+orgDHCPLeaseColumns+` FROM org_dhcp_leases WHERE `+where+` ORDER BY starts_at DESC, id DESC LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgDHCPLease, 0)
	for rows.Next() {
		item, scanErr := scanOrgDHCPLease(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

// OrgDHCPLease reads a lease only from its owning organization.
func (s *Store) OrgDHCPLease(ctx context.Context, orgID, leaseID int64) (OrgDHCPLease, error) {
	if orgID < 1 || leaseID < 1 {
		return OrgDHCPLease{}, ErrNotFound
	}
	var item OrgDHCPLease
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanOrgDHCPLease(row.Scan)
		return scanErr
	}, `SELECT `+orgDHCPLeaseColumns+` FROM org_dhcp_leases WHERE org_id = ? AND id = ?`, orgID, leaseID)
	return item, notFound(err)
}

// CreateOrgDHCPLease stores a lease created by the DHCP service.
func (s *Store) CreateOrgDHCPLease(ctx context.Context, item OrgDHCPLease) (OrgDHCPLease, error) {
	if item.OrgID < 1 || item.ScopeID < 1 {
		return OrgDHCPLease{}, ErrNotFound
	}
	if item.StartsAt.IsZero() {
		item.StartsAt = time.Now().UTC()
	}
	if item.State == "" {
		item.State = "active"
	}
	now := database.FormatTime(time.Now().UTC())
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO org_dhcp_leases (org_id, scope_id, reservation_id, client_identifier, address, hostname, state, starts_at, expires_at, updated_at)
		 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ? FROM org_dhcp_scopes WHERE org_id = ? AND id = ? AND enabled = 1`,
		item.OrgID, item.ScopeID, item.ReservationID, item.ClientIdentifier, item.Address, item.Hostname, item.State,
		database.FormatTime(item.StartsAt), nullableDHCPLeaseExpiry(item.ExpiresAt), now, item.OrgID, item.ScopeID)
	if isUniqueViolation(err) {
		return OrgDHCPLease{}, ErrConflict
	}
	if err != nil {
		return OrgDHCPLease{}, err
	}
	if affectedRows, affectedErr := result.RowsAffected(); affectedErr != nil {
		return OrgDHCPLease{}, affectedErr
	} else if affectedRows == 0 {
		return OrgDHCPLease{}, ErrNotFound
	}
	item.ID, err = result.LastInsertId()
	if err != nil {
		return OrgDHCPLease{}, err
	}
	return s.OrgDHCPLease(ctx, item.OrgID, item.ID)
}

// UpdateOrgDHCPLease updates a lease while keeping its org and scope ownership fixed.
func (s *Store) UpdateOrgDHCPLease(ctx context.Context, item OrgDHCPLease) error {
	if item.OrgID < 1 || item.ScopeID < 1 || item.ID < 1 {
		return ErrNotFound
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE org_dhcp_leases SET reservation_id = ?, client_identifier = ?, address = ?, hostname = ?, state = ?, expires_at = ?, updated_at = ?
		 WHERE org_id = ? AND scope_id = ? AND id = ?`,
		item.ReservationID, item.ClientIdentifier, item.Address, item.Hostname, item.State,
		nullableDHCPLeaseExpiry(item.ExpiresAt), database.FormatTime(time.Now().UTC()), item.OrgID, item.ScopeID, item.ID)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return affected(result, err)
}

// ReleaseOrgDHCPLease marks an org-owned lease released and preserves its history row.
func (s *Store) ReleaseOrgDHCPLease(ctx context.Context, orgID, leaseID int64) (OrgDHCPLease, error) {
	if orgID < 1 || leaseID < 1 {
		return OrgDHCPLease{}, ErrNotFound
	}
	updatedAt := now()
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		lease, err := scanOrgDHCPLease(tx.QueryRowContext(ctx, `SELECT `+orgDHCPLeaseColumns+` FROM org_dhcp_leases WHERE org_id = ? AND id = ?`, orgID, leaseID).Scan)
		if err != nil {
			return notFound(err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE org_dhcp_leases SET state = 'released', updated_at = ? WHERE org_id = ? AND id = ?`,
			database.FormatTime(updatedAt), orgID, leaseID); err != nil {
			return err
		}
		return removeOrgDHCPLeaseDNS(ctx, tx, lease)
	})
	if err != nil {
		return OrgDHCPLease{}, err
	}
	return s.OrgDHCPLease(ctx, orgID, leaseID)
}

func nullableDHCPLeaseExpiry(value *time.Time) any {
	if value == nil || value.IsZero() {
		return nil
	}
	return database.FormatTime(value.UTC())
}
