package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/redxt/src/database"
)

// PrivacyRequest is durable metadata for one account data request.
type PrivacyRequest struct {
	ID                        string
	UserID                    int64
	SubjectID                 string
	Kind                      string
	Status                    string
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
	AvailableAt               time.Time
	ClaimedAt                 time.Time
	ClaimedBy                 string
	Attempts                  int
	ErrorCode                 string
	ExportPath                string
	ExportSize                int64
	ReadyAt                   time.Time
	TerminalAt                time.Time
	StatusCapabilityHash      string
	StatusCapabilityExpiresAt time.Time
	StatusCapabilityUsedAt    time.Time
}

func supportsPrivacyDatabase(db *database.DB) bool {
	if db == nil {
		return false
	}
	switch db.Driver() {
	case database.DriverSQLite, database.DriverLibSQL, database.DriverPostgres:
		return true
	default:
		return false
	}
}

// HasFreshReauthProof checks for a valid proof without consuming it. The
// mutation methods still recheck and consume it transactionally.
func (s *Store) HasFreshReauthProof(ctx context.Context, userID int64, binding string, at time.Time) (bool, error) {
	if userID < 1 || binding == "" {
		return false, nil
	}
	var count int
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&count) },
		`SELECT COUNT(*) FROM reauth_proofs WHERE user_id = ? AND binding = ? AND used_at IS NULL AND expires_at > ?`,
		userID, binding, at.UTC().Unix())
	return count > 0, err
}

// CreatePrivacyRequest consumes a fresh credential-bound proof and creates a
// UUID request or returns the active request for the same account and kind.
// A deletion request may leave the row behind when the account is removed, so
// user_id is intentionally nullable.
func (s *Store) CreatePrivacyRequest(ctx context.Context, userID int64, binding, kind, statusCapabilityHash string, at time.Time) (PrivacyRequest, bool, error) {
	if userID < 1 || binding == "" || (kind != "export" && kind != "delete") ||
		(kind == "delete" && len(statusCapabilityHash) != 64) || (kind == "export" && statusCapabilityHash != "") {
		return PrivacyRequest{}, false, errors.New("store: invalid privacy request")
	}
	at = at.UTC().Truncate(time.Second)
	request := PrivacyRequest{
		ID:          uuid.NewString(),
		UserID:      userID,
		SubjectID:   uuid.NewString(),
		Kind:        kind,
		Status:      "queued",
		CreatedAt:   at,
		UpdatedAt:   at,
		AvailableAt: at,
	}
	if kind == "delete" {
		request.AvailableAt = at.Add(24 * time.Hour)
	}
	created := false
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var proofID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM reauth_proofs WHERE user_id = ? AND binding = ?
			AND used_at IS NULL AND expires_at > ? ORDER BY expires_at DESC LIMIT 1`,
			userID, binding, at.Unix()).Scan(&proofID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrProofRequired
			}
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE reauth_proofs SET used_at = ?
			WHERE id = ? AND user_id = ? AND binding = ? AND used_at IS NULL AND expires_at > ?`,
			at.Unix(), proofID, userID, binding, at.Unix())
		if err := affected(result, err); err != nil {
			if errors.Is(err, ErrNotFound) {
				return ErrProofRequired
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO privacy_subjects (subject_ref, user_id, created_at)
			VALUES (?, ?, ?) ON CONFLICT (user_id) DO NOTHING`, request.SubjectID, userID, at.Unix()); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT subject_ref FROM privacy_subjects WHERE user_id = ?`, userID).Scan(&request.SubjectID); err != nil {
			return err
		}
		activeKey := request.SubjectID + ":" + request.Kind
		result, err = tx.ExecContext(ctx, `INSERT INTO privacy_requests
			(id, kind, user_id, subject_ref, status, active_key, created_at, updated_at, run_after, status_hash)
			VALUES (?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
			request.ID, request.Kind, request.UserID, request.SubjectID, activeKey, at.Unix(), at.Unix(), request.AvailableAt.Unix(), statusCapabilityHash)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		created = count == 1
		if created {
			return nil
		}
		request, err = privacyRequestByUserKind(ctx, tx, userID, kind)
		return err
	})
	if err != nil {
		return PrivacyRequest{}, false, err
	}
	return request, created, nil
}

// CompletePrivacyExport publishes an encrypted export only for the worker
// that currently owns the processing request.
func (s *Store) CompletePrivacyExport(ctx context.Context, id, worker, path string, size int64, at time.Time) (PrivacyRequest, error) {
	if id == "" || worker == "" || path == "" || size < 1 {
		return PrivacyRequest{}, errors.New("store: invalid privacy export completion")
	}
	at = at.UTC().Truncate(time.Second)
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE privacy_requests SET status = 'ready', file_path = ?, file_size = ?, updated_at = ?,
		active_key = subject_ref || ':' || kind || ':' || id, claimed_at = NULL, claimed_by = NULL
		WHERE id = ? AND kind = 'export' AND status = 'processing' AND claimed_by = ?`,
		path, size, at.Unix(), id, worker)
	if err := affected(result, err); err != nil {
		return PrivacyRequest{}, err
	}
	return s.queryPrivacyRequest(ctx, id)
}

// FailPrivacyRequest records only a stable error code and never job contents.
func (s *Store) FailPrivacyRequest(ctx context.Context, id, worker, code string, at time.Time) (PrivacyRequest, error) {
	if id == "" || worker == "" || code == "" {
		return PrivacyRequest{}, errors.New("store: invalid privacy request failure")
	}
	at = at.UTC().Truncate(time.Second)
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE privacy_requests SET status = 'failed', error_code = ?, updated_at = ?, finished_at = ?,
		status_expires_at = CASE WHEN kind = 'delete' THEN ? ELSE NULL END,
		active_key = subject_ref || ':' || kind || ':' || id, claimed_at = NULL, claimed_by = NULL
		WHERE id = ? AND status = 'processing' AND claimed_by = ?`,
		code, at.Unix(), at.Unix(), at.Add(30*24*time.Hour).Unix(), id, worker)
	if err := affected(result, err); err != nil {
		return PrivacyRequest{}, err
	}
	return s.queryPrivacyRequest(ctx, id)
}

func (s *Store) queryPrivacyRequest(ctx context.Context, id string) (PrivacyRequest, error) {
	var request PrivacyRequest
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		request, scanErr = scanPrivacyRequest(row.Scan)
		return scanErr
	}, `SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE id = ?`, id)
	return request, notFound(err)
}

// PrivacyRequestByID returns a request only when it belongs to the account.
func (s *Store) PrivacyRequestByID(ctx context.Context, userID int64, id string) (PrivacyRequest, error) {
	if userID < 1 || id == "" {
		return PrivacyRequest{}, ErrNotFound
	}
	var request PrivacyRequest
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		request, scanErr = scanPrivacyRequest(row.Scan)
		return scanErr
	}, `SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE id = ? AND user_id = ?`, id, userID)
	return request, notFound(err)
}

// CancelPrivacyDeletion consumes a fresh proof and cancels the caller's queued
// deletion request in one transaction.
func (s *Store) CancelPrivacyDeletion(ctx context.Context, userID int64, binding, id string, at time.Time) (PrivacyRequest, error) {
	if userID < 1 || binding == "" || id == "" {
		return PrivacyRequest{}, ErrNotFound
	}
	at = at.UTC().Truncate(time.Second)
	var request PrivacyRequest
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		current, lookupErr := privacyRequestByUserID(ctx, tx, userID, id)
		if lookupErr != nil || current.Kind != "delete" || current.Status != "queued" {
			return ErrNotFound
		}
		var proofID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM reauth_proofs WHERE user_id = ? AND binding = ?
			AND used_at IS NULL AND expires_at > ? ORDER BY expires_at DESC LIMIT 1`,
			userID, binding, at.Unix()).Scan(&proofID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrProofRequired
			}
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE reauth_proofs SET used_at = ?
			WHERE id = ? AND user_id = ? AND binding = ? AND used_at IS NULL AND expires_at > ?`,
			at.Unix(), proofID, userID, binding, at.Unix())
		if err := affected(result, err); err != nil {
			if errors.Is(err, ErrNotFound) {
				return ErrProofRequired
			}
			return err
		}
		result, err = tx.ExecContext(ctx, `UPDATE privacy_requests SET status = 'cancelled', updated_at = ?, finished_at = ?,
			status_expires_at = ?, active_key = subject_ref || ':' || kind || ':' || id
			WHERE id = ? AND user_id = ? AND kind = 'delete' AND status = 'queued'`,
			at.Unix(), at.Unix(), at.Add(30*24*time.Hour).Unix(), id, userID)
		if err := affected(result, err); err != nil {
			return err
		}
		request, err = privacyRequestByID(ctx, tx, id)
		return err
	})
	return request, err
}

// ClaimPrivacyRequest atomically claims the oldest available queued request.
func (s *Store) ClaimPrivacyRequest(ctx context.Context, worker string, at time.Time) (PrivacyRequest, error) {
	if worker == "" {
		return PrivacyRequest{}, errors.New("store: worker identity is required")
	}
	at = at.UTC().Truncate(time.Second)
	var request PrivacyRequest
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM privacy_requests
			WHERE status = 'queued' AND run_after <= ? ORDER BY created_at, id LIMIT 1`, at.Unix()).Scan(&id); err != nil {
			return notFound(err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status = 'processing', claimed_at = ?,
			claimed_by = ?, attempts = attempts + 1, updated_at = ? WHERE id = ? AND status = 'queued' AND run_after <= ?`,
			at.Unix(), worker, at.Unix(), id, at.Unix())
		if err := affected(result, err); err != nil {
			return err
		}
		request, err = privacyRequestByID(ctx, tx, id)
		return err
	})
	return request, err
}

// ClaimPrivacyDeletion claims one cooling-off-complete deletion request.
func (s *Store) ClaimPrivacyDeletion(ctx context.Context, worker string, at time.Time) (PrivacyRequest, error) {
	if worker == "" {
		return PrivacyRequest{}, errors.New("store: worker identity is required")
	}
	at = at.UTC().Truncate(time.Second)
	var request PrivacyRequest
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM privacy_requests
			WHERE kind = 'delete' AND status = 'queued' AND run_after <= ? ORDER BY created_at, id LIMIT 1`, at.Unix()).Scan(&id); err != nil {
			return notFound(err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status = 'processing', claimed_at = ?,
			claimed_by = ?, attempts = attempts + 1, updated_at = ?
			WHERE id = ? AND kind = 'delete' AND status = 'queued' AND run_after <= ?`,
			at.Unix(), worker, at.Unix(), id, at.Unix())
		if err := affected(result, err); err != nil {
			return err
		}
		request, err = privacyRequestByID(ctx, tx, id)
		return err
	})
	return request, err
}

// RecoverAbandonedPrivacyRequests requeues work whose worker stopped for at
// least 15 minutes, failing the third lost attempt with a stable error code.
func (s *Store) RecoverAbandonedPrivacyRequests(ctx context.Context, at time.Time) (int, []PrivacyRequest, error) {
	at = at.UTC().Truncate(time.Second)
	cutoff := at.Add(-15 * time.Minute).Unix()
	requeued := 0
	var failedRequests []PrivacyRequest
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, attempts FROM privacy_requests
			WHERE status = 'processing' AND claimed_at <= ? ORDER BY claimed_at, id`, cutoff)
		if err != nil {
			return err
		}
		type abandoned struct {
			id       string
			attempts int
		}
		var requests []abandoned
		for rows.Next() {
			var request abandoned
			if err := rows.Scan(&request.id, &request.attempts); err != nil {
				_ = rows.Close()
				return err
			}
			requests = append(requests, request)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, request := range requests {
			if request.attempts >= 3 {
				_, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status = 'failed', error_code = 'worker_lost',
					updated_at = ?, finished_at = ?, claimed_at = NULL, claimed_by = NULL,
					active_key = subject_ref || ':' || kind || ':' || id,
					status_expires_at = CASE WHEN kind = 'delete' THEN ? ELSE NULL END
					WHERE id = ? AND status = 'processing' AND claimed_at <= ?`,
					at.Unix(), at.Unix(), at.Add(30*24*time.Hour).Unix(), request.id, cutoff)
				if err != nil {
					return err
				}
				failedRequest, err := privacyRequestByID(ctx, tx, request.id)
				if err != nil {
					return err
				}
				failedRequests = append(failedRequests, failedRequest)
				continue
			}
			_, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status = 'queued', run_after = ?,
				updated_at = ?, claimed_at = NULL, claimed_by = NULL
				WHERE id = ? AND status = 'processing' AND claimed_at <= ?`, at.Unix(), at.Unix(), request.id, cutoff)
			if err != nil {
				return err
			}
			requeued++
		}
		return nil
	})
	if err != nil {
		return requeued, nil, err
	}
	return requeued, failedRequests, nil
}

// ConsumePrivacyStatusCapability reveals one terminal deletion result once.
// The caller passes only a SHA-256 digest; raw capabilities never reach SQL.
func (s *Store) ConsumePrivacyStatusCapability(ctx context.Context, id, capabilityHash string, at time.Time) (PrivacyRequest, error) {
	if id == "" || len(capabilityHash) != 64 {
		return PrivacyRequest{}, ErrNotFound
	}
	at = at.UTC().Truncate(time.Second)
	var request PrivacyRequest
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		scan := tx.QueryRowContext(ctx, `SELECT `+privacyRequestColumns+` FROM privacy_requests
			WHERE id = ? AND kind = 'delete' AND status IN ('completed', 'failed', 'cancelled')
			AND status_hash = ? AND status_used_at IS NULL
			AND status_expires_at > ?`, id, capabilityHash, at.Unix()).Scan
		current, err := scanPrivacyRequest(scan)
		if err != nil {
			return notFound(err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status_used_at = ?, updated_at = ?
			WHERE id = ? AND kind = 'delete' AND status IN ('completed', 'failed', 'cancelled')
			AND status_hash = ? AND status_used_at IS NULL AND status_expires_at > ?`,
			at.Unix(), at.Unix(), id, capabilityHash, at.Unix())
		if err := affected(result, err); err != nil {
			return err
		}
		request, err = privacyRequestByID(ctx, tx, id)
		if err != nil {
			return err
		}
		request.UserID = current.UserID
		return nil
	})
	return request, err
}

const privacyRequestColumns = `id, COALESCE(user_id, 0), subject_ref, kind, status, created_at, updated_at,
	run_after, COALESCE(claimed_at, 0), COALESCE(claimed_by, ''), attempts, COALESCE(error_code, ''),
	COALESCE(file_path, ''), COALESCE(file_size, 0),
	CASE WHEN status = 'ready' THEN updated_at ELSE 0 END, COALESCE(finished_at, 0),
	COALESCE(status_hash, ''), COALESCE(status_expires_at, 0), COALESCE(status_used_at, 0)`

type privacyScanner func(...any) error

func scanPrivacyRequest(scan privacyScanner) (PrivacyRequest, error) {
	var request PrivacyRequest
	var created, updated, available, claimed, ready, terminal, capabilityExpires, capabilityUsed int64
	err := scan(&request.ID, &request.UserID, &request.SubjectID, &request.Kind, &request.Status,
		&created, &updated, &available, &claimed, &request.ClaimedBy, &request.Attempts,
		&request.ErrorCode, &request.ExportPath, &request.ExportSize, &ready, &terminal,
		&request.StatusCapabilityHash, &capabilityExpires, &capabilityUsed)
	if err != nil {
		return PrivacyRequest{}, err
	}
	request.CreatedAt = unixTime(created)
	request.UpdatedAt = unixTime(updated)
	request.AvailableAt = unixTime(available)
	request.ClaimedAt = unixTime(claimed)
	request.ReadyAt = unixTime(ready)
	request.TerminalAt = unixTime(terminal)
	request.StatusCapabilityExpiresAt = unixTime(capabilityExpires)
	request.StatusCapabilityUsedAt = unixTime(capabilityUsed)
	return request, nil
}

func privacyRequestByUserKind(ctx context.Context, tx *sql.Tx, userID int64, kind string) (PrivacyRequest, error) {
	scan := tx.QueryRowContext(ctx, `SELECT `+privacyRequestColumns+` FROM privacy_requests
		WHERE user_id = ? AND kind = ? AND status IN ('queued', 'processing')`, userID, kind).Scan
	request, err := scanPrivacyRequest(scan)
	return request, notFound(err)
}

func privacyRequestByID(ctx context.Context, tx *sql.Tx, id string) (PrivacyRequest, error) {
	scan := tx.QueryRowContext(ctx, `SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE id = ?`, id).Scan
	request, err := scanPrivacyRequest(scan)
	return request, notFound(err)
}

func privacyRequestByUserID(ctx context.Context, tx *sql.Tx, userID int64, id string) (PrivacyRequest, error) {
	scan := tx.QueryRowContext(ctx, `SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE id = ? AND user_id = ?`, id, userID).Scan
	request, err := scanPrivacyRequest(scan)
	return request, notFound(err)
}

func unixTime(value int64) time.Time {
	if value == 0 {
		return time.Time{}
	}
	return time.Unix(value, 0).UTC()
}
