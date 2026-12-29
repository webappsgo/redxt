package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/webappsgo/redxt/src/logging"
)

func migrateNotificationPublicIDs(ctx context.Context, db *DB) error {
	for _, table := range []string{"admin_notifications", "user_notifications"} {
		columns, idType, err := notificationTableColumns(ctx, db, table)
		if err != nil {
			return fmt.Errorf("database: inspect %s identifiers: %w", table, err)
		}
		if notificationTextIDType(idType) && !columns["public_id"] {
			canonical, err := notificationIDsAreCanonical(ctx, db, table)
			if err != nil {
				return fmt.Errorf("database: inspect %s public identifiers: %w", table, err)
			}
			if canonical {
				continue
			}
			if err := replaceLegacyTextNotificationIDs(ctx, db, table); err != nil {
				return fmt.Errorf("database: migrate %s identifiers: %w", table, err)
			}
			continue
		}
		physical := TableName(db, table)
		if !columns["public_id"] {
			if _, err := db.ExecContext(ctx, "ALTER TABLE "+physical+" ADD COLUMN public_id TEXT"); err != nil {
				if !isColumnExistsError(err) {
					return fmt.Errorf("database: add %s public identifier: %w", table, err)
				}
			}
		}
		rows, err := db.QueryContext(ctx, "SELECT id FROM "+physical+" WHERE public_id IS NULL OR public_id = ''")
		if err != nil {
			return fmt.Errorf("database: read %s public identifier backlog: %w", table, err)
		}
		var ids []any
		for rows.Next() {
			var id any
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return fmt.Errorf("database: scan %s internal identifier: %w", table, err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: read %s public identifier backlog: %w", table, err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("database: close %s public identifier backlog: %w", table, err)
		}
		if err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
			for _, id := range ids {
				if _, err := tx.ExecContext(ctx,
					"UPDATE "+physical+" SET public_id = ? WHERE id = ? AND (public_id IS NULL OR public_id = '')",
					"notif_"+logging.NewULID(), id); err != nil {
					return fmt.Errorf("database: backfill %s public identifier: %w", table, err)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		index := "idx_" + table + "_public_id"
		if _, err := db.ExecContext(ctx, "CREATE UNIQUE INDEX IF NOT EXISTS "+index+" ON "+physical+" (public_id)"); err != nil {
			return fmt.Errorf("database: index %s public identifier: %w", table, err)
		}
	}
	return nil
}

func replaceLegacyTextNotificationIDs(ctx context.Context, db *DB, table string) error {
	physical := TableName(db, table)
	rows, err := db.QueryContext(ctx, "SELECT id FROM "+physical)
	if err != nil {
		return err
	}
	var ids []any
	for rows.Next() {
		var id any
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, "UPDATE "+physical+" SET id = ? WHERE id = ?", "notif_"+logging.NewULID(), id); err != nil {
				return err
			}
		}
		return nil
	})
}

func notificationIDsAreCanonical(ctx context.Context, db *DB, table string) (bool, error) {
	rows, err := db.QueryContext(ctx, "SELECT id FROM "+TableName(db, table))
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var value any
		if err := rows.Scan(&value); err != nil {
			return false, err
		}
		id := fmt.Sprint(value)
		if !strings.HasPrefix(id, "notif_") {
			return false, nil
		}
		if _, err := logging.ParseULIDTime(strings.TrimPrefix(id, "notif_")); err != nil {
			return false, nil
		}
	}
	return true, rows.Err()
}

func notificationTableColumns(ctx context.Context, db *DB, table string) (map[string]bool, string, error) {
	physical := TableName(db, table)
	columns := make(map[string]bool)
	if db.Driver() == DriverPostgres {
		rows, err := db.QueryContext(ctx, `SELECT column_name, data_type FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ?`, physical)
		if err != nil {
			return nil, "", err
		}
		defer func() { _ = rows.Close() }()
		idType := ""
		for rows.Next() {
			var name, dataType string
			if err := rows.Scan(&name, &dataType); err != nil {
				return nil, "", err
			}
			columns[name] = true
			if name == "id" {
				idType = dataType
			}
		}
		return columns, idType, rows.Err()
	}
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+physical+")")
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rows.Close() }()
	idType := ""
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, "", err
		}
		columns[name] = true
		if name == "id" {
			idType = dataType
		}
	}
	return columns, idType, rows.Err()
}

func notificationTextIDType(dataType string) bool {
	dataType = strings.ToLower(strings.TrimSpace(dataType))
	return dataType == "text" || strings.Contains(dataType, "char")
}
