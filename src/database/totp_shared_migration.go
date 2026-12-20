package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

func migrateSharedTOTP(ctx context.Context, db *DB, encrypt func(string) (string, int, error)) error {
	for _, account := range []struct {
		table    string
		userType string
	}{
		{table: "admins", userType: "admin"},
		{table: "users", userType: "user"},
	} {
		if err := migrateLegacyTOTPAccountColumns(ctx, db, account.table, account.userType, encrypt); err != nil {
			return fmt.Errorf("migrate legacy TOTP account columns in %s: %w", account.table, err)
		}
	}
	for _, source := range []struct {
		table         string
		accountColumn string
		userType      string
	}{
		{table: "admin_totp_secrets", accountColumn: "admin_id", userType: "admin"},
		{table: legacyUserTOTPSchemaTable, accountColumn: "user_id", userType: "user"},
	} {
		if err := migrateLegacyTOTPTable(ctx, db, source.table, source.accountColumn, source.userType, encrypt); err != nil {
			return fmt.Errorf("migrate legacy TOTP table %s: %w", source.table, err)
		}
	}
	return nil
}

func migrateLegacyTOTPAccountColumns(ctx context.Context, db *DB, table, userType string, encrypt func(string) (string, int, error)) error {
	ctx, cancel := withTimeout(ctx, TimeoutMigration)
	defer cancel()
	columns, err := legacyTOTPColumns(ctx, db, table)
	if err != nil {
		return err
	}
	secrets, enabled := accountTOTPColumns(columns)
	if len(secrets) == 0 {
		return nil
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		selectColumns := []string{quoteSQLIdentifier("id")}
		for _, column := range append(append([]legacyTOTPColumn{}, secrets...), enabled...) {
			selectColumns = append(selectColumns, quoteSQLIdentifier(column.name))
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+strings.Join(selectColumns, ", ")+" FROM "+quoteSQLIdentifier(table)+" ORDER BY id")
		if err != nil {
			return fmt.Errorf("read legacy account TOTP fields: %w", err)
		}
		entries := make([]struct {
			accountID    int64
			secretValue  any
			enabledValue any
		}, 0)
		for rows.Next() {
			values := make([]any, 1+len(secrets)+len(enabled))
			destinations := make([]any, len(values))
			for i := range values {
				destinations[i] = &values[i]
			}
			if err := rows.Scan(destinations...); err != nil {
				return fmt.Errorf("scan legacy account TOTP fields: %w", err)
			}
			accountID, err := legacyTOTPInt64(values[0])
			if err != nil {
				return fmt.Errorf("read account ID: %w", err)
			}
			secretValue, _, err := oneLegacyTOTPValue(secrets, values[1:1+len(secrets)], false)
			if err != nil {
				return fmt.Errorf("account %d: %w", accountID, err)
			}
			enabledValue, _, err := oneLegacyTOTPValue(enabled, values[1+len(secrets):], true)
			if err != nil {
				return fmt.Errorf("account %d: %w", accountID, err)
			}
			entries = append(entries, struct {
				accountID    int64
				secretValue  any
				enabledValue any
			}{accountID: accountID, secretValue: secretValue, enabledValue: enabledValue})
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read legacy account TOTP fields: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close legacy account TOTP fields: %w", err)
		}
		for _, entry := range entries {
			accountID := entry.accountID
			secretValue := entry.secretValue
			enabledValue := entry.enabledValue
			if legacyTOTPHasValue(secretValue) {
				secret, ok := legacyTOTPString(secretValue)
				if !ok {
					return fmt.Errorf("account %d has an unsupported TOTP secret value", accountID)
				}
				if secret != "" {
					if len(enabled) == 0 {
						return fmt.Errorf("account %d has a TOTP secret without an enabled flag", accountID)
					}
					active, err := legacyTOTPBool(enabledValue)
					if err != nil {
						return fmt.Errorf("account %d has an invalid TOTP enabled flag: %w", accountID, err)
					}
					if active {
						encoded, err := canonicalTOTPSecret(secret, encrypt)
						if err != nil {
							return fmt.Errorf("account %d: %w", accountID, err)
						}
						if err := insertSharedTOTP(ctx, tx, userType, accountID, encoded, time.Now().UTC().Unix()); err != nil {
							return err
						}
					}
				}
			}
			assignments := make([]string, 0, len(secrets)+len(enabled))
			args := make([]any, 0, len(secrets)+len(enabled)+1)
			for _, column := range secrets {
				assignments = append(assignments, quoteSQLIdentifier(column.name)+" = ?")
				args = append(args, emptyLegacyTOTPValue(column.typeName, column.nullable))
			}
			for _, column := range enabled {
				assignments = append(assignments, quoteSQLIdentifier(column.name)+" = ?")
				args = append(args, 0)
			}
			if len(assignments) > 0 {
				args = append(args, accountID)
				query := "UPDATE " + quoteSQLIdentifier(table) + " SET " + strings.Join(assignments, ", ") + " WHERE id = ?"
				if _, err := tx.ExecContext(ctx, query, args...); err != nil {
					return fmt.Errorf("empty legacy TOTP fields for account %d: %w", accountID, err)
				}
			}
		}
		return nil
	})
}

func migrateLegacyTOTPTable(ctx context.Context, db *DB, table, accountColumn, userType string, encrypt func(string) (string, int, error)) error {
	ctx, cancel := withTimeout(ctx, TimeoutMigration)
	defer cancel()
	columns, err := legacyTOTPColumns(ctx, db, table)
	if err != nil || len(columns) == 0 {
		return err
	}
	available := make(map[string]legacyTOTPColumn, len(columns))
	for _, column := range columns {
		available[strings.ToLower(column.name)] = column
	}
	if _, ok := available[strings.ToLower(accountColumn)]; !ok {
		return nil
	}
	secretColumn, ok := firstLegacyColumn(available, "secret", "secret_encrypted", "totp_secret", "two_factor_secret")
	if !ok {
		return nil
	}
	enabledColumn, ok := firstLegacyColumn(available, "enabled", "confirmed", "totp_enabled", "two_factor_enabled")
	if !ok {
		return fmt.Errorf("legacy TOTP table has no enabled field")
	}
	selectColumns := []string{quoteSQLIdentifier(accountColumn), quoteSQLIdentifier(secretColumn.name), quoteSQLIdentifier(enabledColumn.name)}
	createdColumn, hasCreated := firstLegacyColumn(available, "created_at")
	if hasCreated {
		selectColumns = append(selectColumns, quoteSQLIdentifier(createdColumn.name))
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT "+strings.Join(selectColumns, ", ")+" FROM "+quoteSQLIdentifier(table)+" ORDER BY "+quoteSQLIdentifier(accountColumn))
		if err != nil {
			return fmt.Errorf("read legacy TOTP credentials: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var accountID int64
			var secretValue, enabledValue any
			var createdValue any
			values := []any{&accountID, &secretValue, &enabledValue}
			if hasCreated {
				values = append(values, &createdValue)
			}
			if err := rows.Scan(values...); err != nil {
				return fmt.Errorf("scan legacy TOTP credential: %w", err)
			}
			secret, ok := legacyTOTPString(secretValue)
			if !ok {
				return fmt.Errorf("account %d has an unsupported TOTP secret value", accountID)
			}
			active, err := legacyTOTPBool(enabledValue)
			if err != nil {
				return fmt.Errorf("account %d has an invalid TOTP enabled flag: %w", accountID, err)
			}
			if secret == "" || !active {
				continue
			}
			encoded, err := canonicalTOTPSecret(secret, encrypt)
			if err != nil {
				return fmt.Errorf("account %d: %w", accountID, err)
			}
			created := time.Now().UTC().Unix()
			if hasCreated {
				if scanned := ScanTime(createdValue); !scanned.IsZero() {
					created = scanned.Unix()
				}
			}
			if err := insertSharedTOTP(ctx, tx, userType, accountID, encoded, created); err != nil {
				return err
			}
		}
		return rows.Err()
	})
}

func accountTOTPColumns(columns []legacyTOTPColumn) ([]legacyTOTPColumn, []legacyTOTPColumn) {
	var secrets, enabled []legacyTOTPColumn
	for _, column := range columns {
		name := strings.ToLower(column.name)
		if !strings.HasPrefix(name, "totp_") && !strings.HasPrefix(name, "two_factor_") {
			continue
		}
		suffix := strings.TrimPrefix(name, "totp_")
		suffix = strings.TrimPrefix(suffix, "two_factor_")
		switch suffix {
		case "secret":
			secrets = append(secrets, column)
		case "enabled":
			enabled = append(enabled, column)
		}
	}
	return secrets, enabled
}

func oneLegacyTOTPValue(columns []legacyTOTPColumn, values []any, zeroIsValue bool) (any, *legacyTOTPColumn, error) {
	var found any
	var selected *legacyTOTPColumn
	for index, value := range values {
		present := legacyTOTPHasValue(value)
		if zeroIsValue && value != nil {
			present = true
		}
		if !present {
			if selected == nil || (found == nil && value != nil) {
				selected = &columns[index]
				found = value
			}
			continue
		}
		foundPresent := legacyTOTPHasValue(found)
		if zeroIsValue && found != nil {
			foundPresent = true
		}
		if selected != nil && foundPresent {
			return nil, nil, fmt.Errorf("multiple populated legacy TOTP fields map to one canonical value")
		}
		selected = &columns[index]
		found = value
	}
	return found, selected, nil
}

func legacyTOTPBool(value any) (bool, error) {
	switch typed := value.(type) {
	case bool:
		return typed, nil
	case int64:
		return typed != 0, nil
	case int32:
		return typed != 0, nil
	case int:
		return typed != 0, nil
	case []byte:
		return legacyTOTPBool(string(typed))
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "1", "true", "yes", "on":
			return true, nil
		case "", "0", "false", "no", "off":
			return false, nil
		}
	}
	return false, fmt.Errorf("unsupported boolean representation")
}

func canonicalTOTPSecret(value string, encrypt func(string) (string, int, error)) (string, error) {
	if strings.HasPrefix(value, "enc:v1:") {
		return value, nil
	}
	if encrypt == nil {
		return "", fmt.Errorf("plaintext TOTP secret has no encryption key available")
	}
	encoded, _, err := encrypt(value)
	if err != nil {
		return "", fmt.Errorf("encrypt TOTP secret: %w", err)
	}
	return EncodeTOTPSecret(encoded), nil
}

func insertSharedTOTP(ctx context.Context, tx *sql.Tx, userType string, userID int64, secret string, created int64) error {
	var exists int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM totp_secrets WHERE user_type = ? AND user_id = ?`, userType, userID).Scan(&exists)
	if err == nil {
		return nil
	}
	if err != sql.ErrNoRows {
		return fmt.Errorf("check existing TOTP credential for %s %d: %w", userType, userID, err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO totp_secrets
		(user_type, user_id, secret, state, pending_expires_at, created_at)
		VALUES (?, ?, ?, 'active', NULL, ?)`, userType, userID, secret, created); err != nil {
		return fmt.Errorf("copy TOTP credential for %s %d: %w", userType, userID, err)
	}
	return nil
}

func firstLegacyColumn(columns map[string]legacyTOTPColumn, names ...string) (legacyTOTPColumn, bool) {
	for _, name := range names {
		column, ok := columns[name]
		if ok {
			return column, true
		}
	}
	return legacyTOTPColumn{}, false
}
