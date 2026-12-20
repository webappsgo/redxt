package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

const legacyUserPasswordHistoryTable = "legacy_password_history_user_v1"

func prepareLegacyPasswordHistory(ctx context.Context, db *DB) error {
	columns, err := legacyTOTPColumns(ctx, db, "password_history")
	if err != nil {
		return err
	}
	if len(columns) == 0 {
		return nil
	}
	for _, column := range columns {
		if strings.EqualFold(column.name, "account_kind") {
			return nil
		}
	}
	legacyColumns, err := legacyTOTPColumns(ctx, db, legacyUserPasswordHistoryTable)
	if err != nil {
		return err
	}
	if len(legacyColumns) > 0 {
		return fmt.Errorf("database: legacy password-history migration table is already occupied")
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE password_history RENAME TO "+quoteSQLIdentifier(legacyUserPasswordHistoryTable)); err != nil {
		legacyColumns, inspectErr := legacyTOTPColumns(ctx, db, legacyUserPasswordHistoryTable)
		if inspectErr == nil && len(legacyColumns) > 0 {
			return nil
		}
		return fmt.Errorf("database: preserve legacy password history: %w", err)
	}
	return nil
}

func migrateLegacyPasswordHistory(ctx context.Context, db *DB) error {
	columns, err := legacyTOTPColumns(ctx, db, legacyUserPasswordHistoryTable)
	if err != nil || len(columns) == 0 {
		return err
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO password_history (account_kind, account_id, hash, created_at)
			SELECT 'user', user_id, hash, `+passwordHistoryEpochExpression(db)+` FROM `+quoteSQLIdentifier(legacyUserPasswordHistoryTable)); err != nil {
			return fmt.Errorf("database: migrate legacy user password history: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "DROP TABLE "+quoteSQLIdentifier(legacyUserPasswordHistoryTable)); err != nil {
			return fmt.Errorf("database: remove migrated legacy password history: %w", err)
		}
		return nil
	})
}

func passwordHistoryEpochExpression(db *DB) string {
	if db != nil && db.Driver() == DriverPostgres {
		return "CAST(EXTRACT(EPOCH FROM created_at) AS BIGINT)"
	}
	return "CAST(strftime('%s', created_at) AS INTEGER)"
}
