package store

import (
	"context"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// PrivacyExportsDueForExpiry lists ready exports older than seven days.
func (s *Store) PrivacyExportsDueForExpiry(ctx context.Context, at time.Time) ([]PrivacyRequest, error) {
	cutoff := at.UTC().Add(-7 * 24 * time.Hour).Unix()
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+privacyRequestColumns+` FROM privacy_requests WHERE kind = 'export' AND status = 'ready' AND ready_at <= ? ORDER BY ready_at, id`, cutoff)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var requests []PrivacyRequest
	for rows.Next() {
		request, err := scanPrivacyRequest(rows.Scan)
		if err != nil {
			return nil, err
		}
		requests = append(requests, request)
	}
	return requests, rows.Err()
}

// ExpirePrivacyExport clears metadata only after the worker removed its file.
func (s *Store) ExpirePrivacyExport(ctx context.Context, id string, at time.Time) error {
	if id == "" {
		return errors.New("store: privacy export ID is required")
	}
	at = at.UTC().Truncate(time.Second)
	cutoff := at.Add(-7 * 24 * time.Hour).Unix()
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE privacy_requests SET status = 'expired', export_path = '', export_size = 0, updated_at = ?
		WHERE id = ? AND kind = 'export' AND status = 'ready' AND ready_at <= ?`, at.Unix(), id, cutoff)
	return affected(result, err)
}

// DeleteTerminalPrivacyRequests removes only metadata whose terminal state is
// at least 30 days old. Ready exports must first pass through file expiry.
func (s *Store) DeleteTerminalPrivacyRequests(ctx context.Context, at time.Time) (int64, error) {
	cutoff := at.UTC().Add(-30 * 24 * time.Hour).Unix()
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM privacy_requests WHERE status IN ('failed', 'completed', 'cancelled', 'expired') AND terminal_at IS NOT NULL AND terminal_at <= ?`, cutoff)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
