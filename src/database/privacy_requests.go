package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// migratePrivacyRequestColumns copies the previous request column names into
// the canonical AI.md fields without dropping legacy columns or request data.
func migratePrivacyRequestColumns(ctx context.Context, db *DB) error {
	columns, err := legacyTOTPColumns(ctx, db, "privacy_requests")
	if err != nil {
		return fmt.Errorf("database: inspect privacy_requests: %w", err)
	}
	present := make(map[string]bool, len(columns))
	for _, column := range columns {
		present[strings.ToLower(column.name)] = true
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		copyColumn := func(oldName, newName, condition string) error {
			if !present[strings.ToLower(oldName)] {
				return nil
			}
			query := `UPDATE privacy_requests SET ` + quoteSQLIdentifier(newName) + ` = ` + quoteSQLIdentifier(oldName) + ` WHERE ` + condition
			if _, err := tx.ExecContext(ctx, query); err != nil {
				return fmt.Errorf("copy %s to %s: %w", oldName, newName, err)
			}
			return nil
		}
		for _, migration := range []struct {
			oldName, newName, condition string
		}{
			{"subject_id", "subject_ref", `subject_ref = '' AND subject_id <> ''`},
			{"available_at", "run_after", `run_after = 0`},
			{"export_path", "file_path", `file_path IS NULL OR file_path = ''`},
			{"export_size", "file_size", `file_size IS NULL`},
			{"terminal_at", "finished_at", `finished_at IS NULL`},
			{"status_capability_hash", "status_hash", `status_hash IS NULL OR status_hash = ''`},
			{"status_capability_expires_at", "status_expires_at", `status_expires_at IS NULL`},
			{"status_capability_used_at", "status_used_at", `status_used_at IS NULL`},
		} {
			if err := copyColumn(migration.oldName, migration.newName, migration.condition); err != nil {
				return err
			}
		}
		return nil
	})
}

// migratePrivacyRequestKeys makes the active-request key match the stable
// subject reference after legacy references have been normalized.
func migratePrivacyRequestKeys(ctx context.Context, db *DB) error {
	if err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE privacy_requests SET active_key = CASE
			WHEN status IN ('queued', 'processing') THEN subject_ref || ':' || kind
			ELSE subject_ref || ':' || kind || ':' || id END`)
		return err
	}); err != nil {
		return fmt.Errorf("database: normalize privacy request keys: %w", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS idx_privacy_requests_active_key ON privacy_requests(active_key)`); err != nil {
		return fmt.Errorf("database: index privacy request active keys: %w", err)
	}
	return nil
}
