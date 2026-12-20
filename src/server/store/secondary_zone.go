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

// SecondaryTransferState records the retry and refresh clock for a secondary.
type SecondaryTransferState struct {
	LastAttemptAt    *time.Time
	LastSuccessAt    *time.Time
	LastError        string
	RefreshRequested bool
}

// ListSecondaryZones returns pending and active secondary zones. Pending
// zones may receive their initial snapshot before DNS ownership verification.
func (s *Store) ListSecondaryZones(ctx context.Context) ([]model.Zone, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+zoneColumns+` FROM zones WHERE kind = 'secondary' AND status IN ('pending', 'active') ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	zones := make([]model.Zone, 0)
	for rows.Next() {
		zone, scanErr := scanZone(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		zones = append(zones, zone)
	}
	return zones, rows.Err()
}

// SecondaryZoneTransferState returns the durable scheduler state for one zone.
func (s *Store) SecondaryZoneTransferState(ctx context.Context, zoneID int64) (SecondaryTransferState, bool, error) {
	var state SecondaryTransferState
	var attempted, succeeded any
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&attempted, &succeeded, &state.LastError, &state.RefreshRequested)
	}, `SELECT last_attempt_at, last_success_at, last_error, refresh_requested FROM zone_transfer_state WHERE zone_id = ?`, zoneID)
	if errors.Is(err, sql.ErrNoRows) {
		return SecondaryTransferState{}, false, nil
	}
	if err != nil {
		return SecondaryTransferState{}, false, err
	}
	state.LastAttemptAt = timePointer(database.ScanTime(attempted))
	state.LastSuccessAt = timePointer(database.ScanTime(succeeded))
	return state, true, nil
}

// RecordSecondaryZoneTransfer stores a bounded diagnostic and advances the
// success clock only after the complete transfer snapshot has been committed.
func (s *Store) RecordSecondaryZoneTransfer(ctx context.Context, zoneID int64, at time.Time, success bool, detail string) error {
	if zoneID < 1 || at.IsZero() {
		return errors.New("store: secondary transfer state requires a zone and timestamp")
	}
	detail = strings.TrimSpace(detail)
	if len(detail) > 500 {
		detail = detail[:500]
	}
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var kind string
		if err := tx.QueryRowContext(ctx, `SELECT kind FROM zones WHERE id = ?`, zoneID).Scan(&kind); err != nil {
			return notFound(err)
		}
		if kind != "secondary" {
			return errors.New("store: transfer state is only valid for secondary zones")
		}
		timestamp := database.FormatTime(at.UTC())
		var result sql.Result
		var err error
		if success {
			result, err = tx.ExecContext(ctx, `UPDATE zone_transfer_state SET last_attempt_at = ?, last_success_at = ?, last_error = '', refresh_requested = 0, updated_at = ? WHERE zone_id = ?`,
				timestamp, timestamp, timestamp, zoneID)
		} else {
			result, err = tx.ExecContext(ctx, `UPDATE zone_transfer_state SET last_attempt_at = ?, last_error = ?, refresh_requested = 0, updated_at = ? WHERE zone_id = ?`,
				timestamp, detail, timestamp, zoneID)
		}
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil || updated > 0 {
			return err
		}
		if success {
			_, err = tx.ExecContext(ctx, `INSERT INTO zone_transfer_state (zone_id, last_attempt_at, last_success_at, last_error, updated_at) VALUES (?, ?, ?, '', ?)`,
				zoneID, timestamp, timestamp, timestamp)
		} else {
			_, err = tx.ExecContext(ctx, `INSERT INTO zone_transfer_state (zone_id, last_attempt_at, last_error, updated_at) VALUES (?, ?, ?, ?)`,
				zoneID, timestamp, detail, timestamp)
		}
		return err
	})
}

// RequestSecondaryZoneTransfer preserves the last successful transfer clock
// and marks the next cluster-wide scheduler pass for immediate refresh.
func (s *Store) RequestSecondaryZoneTransfer(ctx context.Context, zoneID int64) error {
	if zoneID < 1 {
		return errors.New("store: secondary transfer request requires a zone")
	}
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var kind string
		if err := tx.QueryRowContext(ctx, `SELECT kind FROM zones WHERE id = ?`, zoneID).Scan(&kind); err != nil {
			return notFound(err)
		}
		if kind != "secondary" {
			return errors.New("store: transfer requests are only valid for secondary zones")
		}
		result, err := tx.ExecContext(ctx, `UPDATE zone_transfer_state SET refresh_requested = 1, updated_at = ? WHERE zone_id = ?`,
			database.FormatTime(now()), zoneID)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil || updated > 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO zone_transfer_state (zone_id, refresh_requested, updated_at) VALUES (?, 1, ?)`,
			zoneID, database.FormatTime(now()))
		return err
	})
}
