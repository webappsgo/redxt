package database

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
)

type legacyTOTPColumn struct {
	name     string
	typeName string
	nullable bool
}

const legacyUserTOTPSchemaTable = "legacy_totp_secrets_v1"

// prepareLegacyTOTPSchema preserves the earlier user-only table before the
// canonical polymorphic table is created. The old table remains available to
// the one-time data migration and is never used by runtime authentication.
func prepareLegacyTOTPSchema(ctx context.Context, db *DB) error {
	columns, err := legacyTOTPColumns(ctx, db, "totp_secrets")
	if err != nil {
		return err
	}
	if len(columns) == 0 {
		return nil
	}
	for _, column := range columns {
		if strings.EqualFold(column.name, "user_type") {
			return nil
		}
	}
	legacyColumns, err := legacyTOTPColumns(ctx, db, legacyUserTOTPSchemaTable)
	if err != nil {
		return err
	}
	if len(legacyColumns) > 0 {
		return fmt.Errorf("database: both legacy and canonical TOTP table names are occupied")
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE totp_secrets RENAME TO "+quoteSQLIdentifier(legacyUserTOTPSchemaTable)); err != nil {
		legacyColumns, inspectErr := legacyTOTPColumns(ctx, db, legacyUserTOTPSchemaTable)
		if inspectErr == nil && len(legacyColumns) > 0 {
			return nil
		}
		return fmt.Errorf("database: preserve legacy TOTP table: %w", err)
	}
	return nil
}

func migrateLegacyTOTPColumns(ctx context.Context, db *DB, encrypt func(string) (string, int, error)) error {
	if db == nil {
		return fmt.Errorf("legacy TOTP migration: nil users database")
	}
	return migrateSharedTOTP(ctx, db, encrypt)
}

func legacyTOTPString(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case []byte:
		return string(typed), true
	default:
		return "", false
	}
}

func legacyTOTPColumns(ctx context.Context, db *DB, table string) ([]legacyTOTPColumn, error) {
	var query string
	if db.Driver() == DriverPostgres {
		query = `SELECT column_name, data_type, is_nullable FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ` + sqlPlaceholder(db.Driver(), 1) + ` ORDER BY ordinal_position`
	} else {
		query = "PRAGMA table_info(" + quoteSQLIdentifier(table) + ")"
	}
	var rows *sql.Rows
	var err error
	if db.Driver() == DriverPostgres {
		rows, err = db.QueryContext(ctx, query, table)
	} else {
		rows, err = db.QueryContext(ctx, query)
	}
	if err != nil {
		return nil, fmt.Errorf("inspect table %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	columns := make([]legacyTOTPColumn, 0)
	for rows.Next() {
		var column legacyTOTPColumn
		if db.Driver() == DriverPostgres {
			var isNullable string
			if err := rows.Scan(&column.name, &column.typeName, &isNullable); err != nil {
				return nil, fmt.Errorf("scan columns of %s: %w", table, err)
			}
			column.nullable = strings.EqualFold(isNullable, "yes")
		} else {
			var ordinal, notNull, primaryKey int
			var defaultValue any
			if err := rows.Scan(&ordinal, &column.name, &column.typeName, &notNull, &defaultValue, &primaryKey); err != nil {
				return nil, fmt.Errorf("scan columns of %s: %w", table, err)
			}
			column.nullable = notNull == 0 && primaryKey == 0
		}
		columns = append(columns, column)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read columns of %s: %w", table, err)
	}
	return columns, nil
}

func legacyTOTPHasValue(value any) bool {
	switch typed := value.(type) {
	case nil:
		return false
	case string:
		return typed != ""
	case []byte:
		return len(typed) > 0
	case int64:
		return typed != 0
	case int32:
		return typed != 0
	case int:
		return typed != 0
	case bool:
		return typed
	default:
		return true
	}
}

func legacyTOTPInt64(value any) (int64, error) {
	switch typed := value.(type) {
	case int64:
		return typed, nil
	case int:
		return int64(typed), nil
	case []byte:
		return strconv.ParseInt(string(typed), 10, 64)
	case string:
		return strconv.ParseInt(typed, 10, 64)
	default:
		return 0, fmt.Errorf("unsupported account ID type %T", value)
	}
}

func emptyLegacyTOTPValue(typeName string, nullable bool) any {
	if nullable {
		return nil
	}
	typeName = strings.ToLower(typeName)
	if strings.Contains(typeName, "int") || strings.Contains(typeName, "bool") || strings.Contains(typeName, "real") || strings.Contains(typeName, "numeric") || strings.Contains(typeName, "decimal") {
		return 0
	}
	return ""
}

func quoteSQLIdentifier(identifier string) string {
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}

func sqlPlaceholder(driver string, position int) string {
	if driver == DriverPostgres {
		return "$" + strconv.Itoa(position)
	}
	return "?"
}
