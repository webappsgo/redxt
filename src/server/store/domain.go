package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

// domainColumns is the column list shared by every custom domain read.
const domainColumns = `id, owner_type, owner_id, org_id, domain, purpose, is_apex, is_wildcard,
	verification_status, verification_token, verification_expires_at, verified_at, last_check_at,
	check_count, ssl_enabled, ssl_status, ssl_challenge, ssl_provider, ssl_credentials,
	ssl_cert_pem, ssl_key_pem, ssl_issued_at,
	ssl_expires_at, ssl_last_error, status, suspended_reason,
	created_at, updated_at`

// scanDomain reads one row in domainColumns order.
func scanDomain(scan func(...any) error) (model.Domain, error) {
	var (
		d                                              model.Domain
		apex, wildcard, sslEnabled                     int
		verificationExpires, verified, checked, issued any
		sslExpires, created, upd                       any
	)
	err := scan(&d.ID, &d.OwnerType, &d.OwnerID, &d.OrgID, &d.Name, &d.Purpose, &apex, &wildcard,
		&d.VerificationStatus, &d.VerificationToken, &verificationExpires, &verified, &checked,
		&d.CheckCount, &sslEnabled, &d.SSLStatus, &d.SSLChallenge, &d.SSLProvider, &d.SSLCredentials,
		&d.SSLCertPEM, &d.SSLKeyPEM, &issued,
		&sslExpires, &d.SSLLastError, &d.Status, &d.SuspendReason,
		&created, &upd)
	if err != nil {
		return model.Domain{}, err
	}
	d.IsApex = apex != 0
	d.IsWildcard = wildcard != 0
	d.SSLEnabled = sslEnabled != 0
	d.VerificationExpiresAt = database.ScanTime(verificationExpires)
	d.VerifiedAt = database.ScanTime(verified)
	d.LastCheckAt = database.ScanTime(checked)
	d.SSLIssuedAt = database.ScanTime(issued)
	d.SSLExpiresAt = database.ScanTime(sslExpires)
	d.CreatedAt = database.ScanTime(created)
	d.UpdatedAt = database.ScanTime(upd)
	return d, nil
}

// normalizeDomain lowercases a hostname and drops the trailing dot, so
// the UNIQUE constraint on domain sees one spelling per name.
func normalizeDomain(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// CreateDomain registers a custom domain in the pending state.
//
// The row is written unverified and inactive whatever the caller asked
// for: PART 36 requires proof of control before a domain serves
// anything, and refusing to accept a caller-supplied status here is what
// makes that impossible to skip.
func (s *Store) CreateDomain(ctx context.Context, d model.Domain) (model.Domain, error) {
	return s.CreateDomainWithLimits(ctx, d, 0, 0, false)
}

// CreateDomainWithLimits serializes a domain claim against other claims for
// the organization so concurrent inserts cannot pass the same cap check.
func (s *Store) CreateDomainWithLimits(ctx context.Context, d model.Domain, maxPerOrg, maxPerUser int, personal bool) (model.Domain, error) {
	if d.OwnerType == "" {
		d.OwnerType = "org"
	}
	if d.OwnerID == 0 {
		d.OwnerID = d.OrgID
	}
	if (d.OwnerType != "user" && d.OwnerType != "org") || d.OwnerID <= 0 {
		return model.Domain{}, errors.New("store: invalid custom domain owner")
	}
	ts := database.FormatTime(now())
	var id int64
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		// A no-op update obtains the organization row lock on SQL databases and
		// the write lock on SQLite before reading the current domain count.
		if _, err := tx.ExecContext(ctx, `UPDATE organizations SET updated_at = updated_at WHERE id = ?`, d.OrgID); err != nil {
			return err
		}
		if maxPerOrg > 0 || (personal && maxPerUser > 0) {
			var held int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM custom_domains WHERE org_id = ?`, d.OrgID).Scan(&held); err != nil {
				return err
			}
			if (maxPerOrg > 0 && held >= maxPerOrg) || (personal && maxPerUser > 0 && held >= maxPerUser) {
				return ErrDomainLimit
			}
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO custom_domains (owner_type, owner_id, org_id, domain, purpose, is_apex,
				is_wildcard, verification_status, verification_token, verification_expires_at, check_count,
				ssl_enabled, ssl_status, ssl_challenge, ssl_last_error, status,
				suspended_reason, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, '', '', ?, '', ?, ?)`,
			d.OwnerType, d.OwnerID, d.OrgID, normalizeDomain(d.Name), d.Purpose, boolInt(d.IsApex),
			boolInt(d.IsWildcard), model.VerificationPending, d.VerificationToken, nullableTime(d.VerificationExpiresAt),
			boolInt(d.SSLEnabled), model.SSLNone, model.DomainPending, ts, ts)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		if isUniqueViolation(err) {
			return model.Domain{}, ErrConflict
		}
		return model.Domain{}, err
	}
	return s.DomainByID(ctx, id)
}

// RenewDomainVerification replaces an expired pending ownership challenge.
// The expiry predicate makes simultaneous DNS-instruction requests converge
// on one stored token rather than invalidating one another repeatedly.
func (s *Store) RenewDomainVerification(ctx context.Context, id int64, token string, expiresAt, at time.Time) (model.Domain, error) {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE custom_domains SET verification_status = ?, verification_token = ?,
			verification_expires_at = ?, updated_at = ?
		 WHERE id = ? AND verification_status <> ? AND status <> ?
			AND (verification_expires_at IS NULL OR verification_expires_at <= ?)`,
		model.VerificationPending, token, database.FormatTime(expiresAt), database.FormatTime(at),
		id, model.VerificationVerified, model.DomainActive, database.FormatTime(at))
	if err := affected(res, err); err != nil && !errors.Is(err, ErrNotFound) {
		return model.Domain{}, err
	}
	return s.DomainByID(ctx, id)
}

// DomainByID reads one custom domain by primary key.
func (s *Store) DomainByID(ctx context.Context, id int64) (model.Domain, error) {
	var d model.Domain
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			d, scanErr = scanDomain(row.Scan)
			return scanErr
		},
		`SELECT `+domainColumns+` FROM custom_domains WHERE id = ?`, id)
	return d, notFound(err)
}

// DomainByName reads one custom domain by hostname. This is the lookup
// the request router uses to decide which organization's surface a
// request for an unfamiliar Host header belongs to.
func (s *Store) DomainByName(ctx context.Context, name string) (model.Domain, error) {
	var d model.Domain
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			d, scanErr = scanDomain(row.Scan)
			return scanErr
		},
		`SELECT `+domainColumns+` FROM custom_domains WHERE domain = ?`,
		normalizeDomain(name))
	return d, notFound(err)
}

// ListOrgDomains returns every domain an organization has registered.
func (s *Store) ListOrgDomains(ctx context.Context, orgID int64) ([]model.Domain, error) {
	return s.domainList(ctx,
		`SELECT `+domainColumns+` FROM custom_domains WHERE owner_type = 'org' AND owner_id = ?
		 ORDER BY domain`, orgID)
}

// DomainByOwnerName resolves one domain only when its hostname and owner
// identity both match the caller's scope.
func (s *Store) DomainByOwnerName(ctx context.Context, ownerType string, ownerID int64, name string) (model.Domain, error) {
	var d model.Domain
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			d, scanErr = scanDomain(row.Scan)
			return scanErr
		},
		`SELECT `+domainColumns+` FROM custom_domains
		 WHERE owner_type = ? AND owner_id = ? AND domain = ?`,
		ownerType, ownerID, normalizeDomain(name))
	return d, notFound(err)
}

// ListDomainsByOwner returns only domains belonging to one user or
// organization identity.
func (s *Store) ListDomainsByOwner(ctx context.Context, ownerType string, ownerID int64) ([]model.Domain, error) {
	return s.domainList(ctx,
		`SELECT `+domainColumns+` FROM custom_domains
		 WHERE owner_type = ? AND owner_id = ? ORDER BY domain`, ownerType, ownerID)
}

// ListDomainsByOwnerPage returns one bounded owner-scoped page and its total.
func (s *Store) ListDomainsByOwnerPage(ctx context.Context, ownerType string, ownerID int64, limit, offset int) ([]model.Domain, int, error) {
	if limit <= 0 {
		limit = 25
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	domains, err := s.domainList(ctx,
		`SELECT `+domainColumns+` FROM custom_domains
		 WHERE owner_type = ? AND owner_id = ? ORDER BY domain LIMIT ? OFFSET ?`, ownerType, ownerID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	var total int
	err = database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM custom_domains WHERE owner_type = ? AND owner_id = ?`, ownerType, ownerID)
	if err != nil {
		return nil, 0, err
	}
	return domains, total, nil
}

// ListAllDomains returns a bounded administrator page and the full count.
func (s *Store) ListAllDomains(ctx context.Context, limit, offset int) ([]model.Domain, int, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 250 {
		limit = 250
	}
	if offset < 0 {
		offset = 0
	}
	domains, err := s.domainList(ctx,
		`SELECT `+domainColumns+` FROM custom_domains ORDER BY domain LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	var total int
	err = database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM custom_domains`)
	if err != nil {
		return nil, 0, err
	}
	return domains, total, nil
}

// ListServableDomains returns every verified, active domain, which is the
// set the TLS layer must be able to answer for.
func (s *Store) ListServableDomains(ctx context.Context) ([]model.Domain, error) {
	return s.domainList(ctx,
		`SELECT `+domainColumns+` FROM custom_domains
		 WHERE verification_status = ? AND status = ?
		 ORDER BY domain`, model.VerificationVerified, model.DomainActive)
}

// ListPendingVerification returns the domains still awaiting proof of
// control, oldest check first, which is the order the scheduler retries
// them in.
func (s *Store) ListPendingVerification(ctx context.Context, limit int) ([]model.Domain, error) {
	if limit <= 0 {
		limit = 50
	}
	return s.domainList(ctx,
		`SELECT `+domainColumns+` FROM custom_domains
		 WHERE verification_status IN (?, ?)
		 ORDER BY last_check_at ASC, id ASC
		 LIMIT ?`, model.VerificationPending, model.VerificationFailed, limit)
}

// ListExpiredUnverifiedDomains returns pending claims whose verification
// window elapsed, for the PART 36 cleanup task.
func (s *Store) ListExpiredUnverifiedDomains(ctx context.Context, cutoff time.Time, limit int) ([]model.Domain, error) {
	if limit <= 0 {
		limit = 100
	}
	return s.domainList(ctx,
		`SELECT `+domainColumns+` FROM custom_domains
		 WHERE verification_status <> ? AND status = ?
		   AND verification_expires_at IS NOT NULL AND verification_expires_at <= ?
		 ORDER BY verification_expires_at, id LIMIT ?`,
		model.VerificationVerified, model.DomainPending, database.FormatTime(cutoff.UTC()), limit)
}

// ListRenewals returns the active domains whose certificate expires at or
// before the cutoff.
func (s *Store) ListRenewals(ctx context.Context, cutoff time.Time) ([]model.Domain, error) {
	return s.domainList(ctx,
		`SELECT `+domainColumns+` FROM custom_domains
		 WHERE ssl_enabled = 1 AND status = ?
		   AND ssl_expires_at IS NOT NULL AND ssl_expires_at <= ?
		 ORDER BY ssl_expires_at`,
		model.DomainActive, database.FormatTime(cutoff.UTC()))
}

// domainList runs a domain query and collects its rows.
func (s *Store) domainList(ctx context.Context, query string, args ...any) ([]model.Domain, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		query, args...)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()

	var out []model.Domain
	for rows.Next() {
		d, scanErr := scanDomain(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// UpdateDomainPurpose changes which surface a domain serves.
func (s *Store) UpdateDomainPurpose(ctx context.Context, id int64, purpose string) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE custom_domains SET purpose = ?, updated_at = ? WHERE id = ?`,
		purpose, database.FormatTime(now()), id)
	return affected(res, err)
}

// RecordVerificationAttempt stores the outcome of one ownership check.
// A successful check stamps verified_at; a failed one only advances the
// counter, leaving the domain unverified and therefore unservable.
func (s *Store) RecordVerificationAttempt(ctx context.Context, id int64, status string) error {
	ts := database.FormatTime(now())

	var verifiedAt any
	if status == model.VerificationVerified {
		verifiedAt = ts
	}

	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE custom_domains
		 SET verification_status = ?, verified_at = ?, last_check_at = ?,
			check_count = check_count + 1, updated_at = ?
		 WHERE id = ?`,
		status, verifiedAt, ts, ts, id)
	return affected(res, err)
}

// ActivateDomain puts a verified domain into service.
//
// The verification_status guard is in the statement, so a domain that
// has not proven ownership cannot be activated even by a caller that
// skipped the service-layer check.
func (s *Store) ActivateDomain(ctx context.Context, id int64) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE custom_domains
		 SET status = ?, suspended_reason = '', updated_at = ?
		 WHERE id = ? AND verification_status = ?`,
		model.DomainActive, database.FormatTime(now()), id,
		model.VerificationVerified)
	return affected(res, err)
}

// SuspendDomain takes a domain out of service with a stated reason.
func (s *Store) SuspendDomain(ctx context.Context, id int64, reason string) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE custom_domains
		 SET status = ?, suspended_reason = ?, updated_at = ?
		 WHERE id = ?`,
		model.DomainSuspended, reason, database.FormatTime(now()), id)
	return affected(res, err)
}

// SetDomainSSL records the certificate state for a domain after an ACME
// attempt, whether it succeeded or failed.
func (s *Store) SetDomainSSL(ctx context.Context, d model.Domain) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE custom_domains
		 SET ssl_enabled = ?, ssl_status = ?, ssl_challenge = ?,
			ssl_provider = ?, ssl_credentials = ?, ssl_cert_pem = ?, ssl_key_pem = ?,
			ssl_issued_at = ?, ssl_expires_at = ?, ssl_last_error = ?,
			updated_at = ?
		 WHERE id = ?`,
		boolInt(d.SSLEnabled), d.SSLStatus, d.SSLChallenge,
		d.SSLProvider, d.SSLCredentials, d.SSLCertPEM, d.SSLKeyPEM,
		nullTime(d.SSLIssuedAt), nullTime(d.SSLExpiresAt), d.SSLLastError,
		database.FormatTime(now()), d.ID)
	return affected(res, err)
}

// DeleteDomain removes a custom domain after preserving audit snapshots and
// clearing their nullable FK, so the trail survives the claim.
func (s *Store) DeleteDomain(ctx context.Context, id int64) error {
	if _, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE custom_domain_audit_history SET domain_id = NULL WHERE domain_id = ?`, id); err != nil {
		return err
	}
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM custom_domains WHERE id = ?`, id)
	return affected(res, err)
}
