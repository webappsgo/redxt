package database

import (
	"context"
	"fmt"
	"strings"
)

const legacyEmailVerificationTableSuffix = "_legacy_v1"

func emailVerificationTableNames(db *DB) (string, string) {
	canonical := TableName(db, "email_verifications")
	return canonical, canonical + legacyEmailVerificationTableSuffix
}

func prepareLegacyEmailVerificationSchema(ctx context.Context, db *DB) error {
	if db == nil {
		return fmt.Errorf("database: nil users database")
	}
	canonical, legacy := emailVerificationTableNames(db)
	columns, err := legacyTOTPColumns(ctx, db, canonical)
	if err != nil {
		return fmt.Errorf("database: inspect email verification schema: %w", err)
	}
	if len(columns) == 0 {
		return nil
	}
	for _, column := range columns {
		if strings.EqualFold(column.name, "user_type") {
			return nil
		}
	}
	legacyColumns, err := legacyTOTPColumns(ctx, db, legacy)
	if err != nil {
		return fmt.Errorf("database: inspect legacy email verification schema: %w", err)
	}
	if len(legacyColumns) > 0 {
		return fmt.Errorf("database: both legacy and canonical email verification tables are occupied")
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE "+quoteSQLIdentifier(canonical)+" RENAME TO "+quoteSQLIdentifier(legacy)); err != nil {
		legacyColumns, inspectErr := legacyTOTPColumns(ctx, db, legacy)
		if inspectErr == nil && len(legacyColumns) > 0 {
			return nil
		}
		return fmt.Errorf("database: preserve legacy email verification table: %w", err)
	}
	return nil
}

func migrateLegacyEmailVerifications(ctx context.Context, db *DB) error {
	canonical, legacy := emailVerificationTableNames(db)
	columns, err := legacyTOTPColumns(ctx, db, legacy)
	if err != nil {
		return fmt.Errorf("database: inspect legacy email verification table: %w", err)
	}
	if len(columns) == 0 {
		return nil
	}
	available := make(map[string]bool, len(columns))
	for _, column := range columns {
		available[strings.ToLower(column.name)] = true
	}
	for _, required := range []string{"user_id", "email", "token_hash", "created_at", "expires_at"} {
		if !available[required] {
			return fmt.Errorf("database: legacy email verification table is missing %s", required)
		}
	}
	timeExpression := func(column string) string {
		if db.Driver() == DriverPostgres {
			return "CAST(EXTRACT(EPOCH FROM " + column + ") AS BIGINT)"
		}
		return "CAST(strftime('%s', " + column + ") AS INTEGER)"
	}
	verifiedColumn := "NULL"
	if available["used_at"] {
		verifiedColumn = timeExpression("used_at")
	} else if available["verified_at"] {
		verifiedColumn = timeExpression("verified_at")
	}
	statement := `INSERT INTO ` + quoteSQLIdentifier(canonical) + `
		(user_type, user_id, email, purpose, token_hash, created_at, expires_at, verified_at)
		SELECT 'user', user_id, email, 'account', token_hash, ` + timeExpression("created_at") + `, ` + timeExpression("expires_at") + `, ` + verifiedColumn + `
		FROM ` + quoteSQLIdentifier(legacy) + `
		WHERE NOT EXISTS (SELECT 1 FROM ` + quoteSQLIdentifier(canonical) + ` current
			WHERE current.token_hash = ` + quoteSQLIdentifier(legacy) + `.token_hash)
		ON CONFLICT (token_hash) DO NOTHING`
	if _, err := db.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("database: migrate legacy email verifications: %w", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_email_verifications_expires_canonical ON `+quoteSQLIdentifier(canonical)+`(expires_at)`); err != nil {
		return fmt.Errorf("database: index canonical email verifications: %w", err)
	}
	return nil
}
