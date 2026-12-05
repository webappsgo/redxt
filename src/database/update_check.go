package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// UpdateCheckState is the last successful server release check.
type UpdateCheckState struct {
	Branch         string
	CurrentVersion string
	LatestVersion  string
	Available      bool
	CheckedAt      time.Time
}

// SaveUpdateCheckState atomically replaces the singleton successful result.
func SaveUpdateCheckState(ctx context.Context, db *DB, state UpdateCheckState) error {
	if state.Branch == "" || state.CurrentVersion == "" || state.LatestVersion == "" || state.CheckedAt.IsZero() {
		return errors.New("database: incomplete update check state")
	}
	available := 0
	if state.Available {
		available = 1
	}
	_, err := ExecContext(ctx, db, TimeoutWrite, `
		INSERT INTO update_check_state (id, branch, current_version, latest_version, available, checked_at)
		VALUES ('server', ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			branch = excluded.branch,
			current_version = excluded.current_version,
			latest_version = excluded.latest_version,
			available = excluded.available,
			checked_at = excluded.checked_at
	`, state.Branch, state.CurrentVersion, state.LatestVersion, available, state.CheckedAt.UTC())
	if err != nil {
		return fmt.Errorf("database: save update check state: %w", err)
	}
	return nil
}

// LoadUpdateCheckState reads the last successful result. A missing row is
// reported as (nil, nil), leaving callers free to render the state as unknown.
func LoadUpdateCheckState(ctx context.Context, db *DB) (*UpdateCheckState, error) {
	var state UpdateCheckState
	var available int
	err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&state.Branch, &state.CurrentVersion, &state.LatestVersion, &available, &state.CheckedAt)
	}, `SELECT branch, current_version, latest_version, available, checked_at
	   FROM update_check_state WHERE id = 'server'`)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("database: load update check state: %w", err)
	}
	state.Available = available != 0
	state.CheckedAt = state.CheckedAt.UTC()
	return &state, nil
}

// LoadLatestTaskStatus returns the latest scheduler status for taskName.
// An empty status means the task has never run.
func LoadLatestTaskStatus(ctx context.Context, db *DB, taskName string) (string, error) {
	var status string
	err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&status)
	}, `SELECT status FROM scheduler_history WHERE task_name = ? ORDER BY started_at DESC, id DESC LIMIT 1`, taskName)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("database: load scheduler task status: %w", err)
	}
	return status, nil
}
