package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// ClaimPrivacyExportRequest atomically assigns the oldest available export
// request to one worker. Deletion requests remain available to the deletion
// worker and cannot be accidentally consumed by the export processor.
func (s *Store) ClaimPrivacyExportRequest(ctx context.Context, worker string, at time.Time) (PrivacyRequest, error) {
	if worker == "" {
		return PrivacyRequest{}, errors.New("store: worker identity is required")
	}
	at = at.UTC().Truncate(time.Second)
	var request PrivacyRequest
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM privacy_requests
			WHERE kind = 'export' AND status = 'queued' AND available_at <= ? ORDER BY created_at, id LIMIT 1`, at.Unix()).Scan(&id); err != nil {
			return notFound(err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET status = 'processing', claimed_at = ?,
			claimed_by = ?, attempts = attempts + 1, updated_at = ? WHERE id = ? AND kind = 'export'
			AND status = 'queued' AND available_at <= ?`, at.Unix(), worker, at.Unix(), id, at.Unix())
		if err := affected(result, err); err != nil {
			return err
		}
		request, err = privacyRequestByID(ctx, tx, id)
		return err
	})
	return request, err
}

// RetryPrivacyExport releases a failed transient attempt and applies bounded
// exponential backoff, capped at the AI.md maximum of 24 hours.
func (s *Store) RetryPrivacyExport(ctx context.Context, id, worker string, at time.Time) (PrivacyRequest, error) {
	if id == "" || worker == "" {
		return PrivacyRequest{}, errors.New("store: invalid privacy export retry")
	}
	at = at.UTC().Truncate(time.Second)
	var attempts int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&attempts) },
		`SELECT attempts FROM privacy_requests WHERE id = ? AND kind = 'export' AND status = 'processing' AND claimed_by = ?`, id, worker); err != nil {
		return PrivacyRequest{}, notFound(err)
	}
	shift := min(attempts, 11)
	delay := time.Minute * time.Duration(1<<shift)
	if delay > 24*time.Hour {
		delay = 24 * time.Hour
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE privacy_requests SET status = 'queued', available_at = ?, updated_at = ?, claimed_at = NULL,
		claimed_by = '', error_code = '' WHERE id = ? AND kind = 'export' AND status = 'processing' AND claimed_by = ?`,
		at.Add(delay).Unix(), at.Unix(), id, worker)
	if err := affected(result, err); err != nil {
		return PrivacyRequest{}, err
	}
	return s.queryPrivacyRequest(ctx, id)
}
