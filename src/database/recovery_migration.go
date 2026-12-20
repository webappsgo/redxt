package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type legacyRecoveryKey struct {
	userType string
	userID   int64
	keyHash  string
	state    string
	usedAt   any
	created  any
}

// migrateLegacyRecoveryKeys copies existing per-factor hashes into the
// account-scoped recovery_keys table. Once an account has a shared set, its
// legacy rows are left untouched and are not imported again.
func migrateLegacyRecoveryKeys(ctx context.Context, db *DB) error {
	if db == nil {
		return fmt.Errorf("database: users recovery migration requires a database")
	}
	owners := make(map[string]bool)
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT user_type, user_id FROM recovery_keys`)
	if err != nil {
		return fmt.Errorf("database: list shared recovery-key owners: %w", err)
	}
	for rows.Next() {
		var userType string
		var userID int64
		if err := rows.Scan(&userType, &userID); err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: scan shared recovery-key owner: %w", err)
		}
		owners[recoveryOwnerKey(userType, userID)] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("database: read shared recovery-key owners: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("database: close shared recovery-key owners: %w", err)
	}

	entries := make(map[string]legacyRecoveryKey)
	if err := collectLegacyAdminRecoveryKeys(ctx, db, owners, entries); err != nil {
		return err
	}
	if err := collectLegacyUserRecoveryKeys(ctx, db, owners, entries); err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		for _, entry := range entries {
			var exists int
			if err := tx.QueryRowContext(ctx, `SELECT 1 FROM recovery_keys WHERE key_hash = ?`, entry.keyHash).Scan(&exists); err == nil {
				continue
			} else if err != sql.ErrNoRows {
				return fmt.Errorf("database: check legacy recovery-key hash: %w", err)
			}
			var usedAt any
			if entry.usedAt != nil {
				usedAt = ScanTime(entry.usedAt).Unix()
			}
			createdAt := ScanTime(entry.created).Unix()
			if createdAt <= 0 {
				createdAt = time.Now().UTC().Unix()
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys
				(user_type, user_id, set_id, key_hash, state, used_at, created_at)
				VALUES (?, ?, 'legacy-v1', ?, ?, ?, ?)`,
				entry.userType, entry.userID, entry.keyHash, entry.state, usedAt, createdAt); err != nil {
				return fmt.Errorf("database: import legacy recovery key: %w", err)
			}
		}
		return nil
	})
}

func collectLegacyAdminRecoveryKeys(ctx context.Context, db *DB, owners map[string]bool, entries map[string]legacyRecoveryKey) error {
	rows, err := db.QueryContext(ctx, `SELECT c.admin_id, c.code_hash, c.used_at, c.created_at,
		CASE WHEN EXISTS (SELECT 1 FROM totp_secrets t WHERE t.user_type = 'admin' AND t.user_id = c.admin_id AND t.state = 'active')
			OR EXISTS (SELECT 1 FROM admin_passkeys p WHERE p.admin_id = c.admin_id AND p.confirmed = 1)
			THEN 'active' ELSE 'pending_ack' END
		FROM admin_recovery_codes c`)
	if err != nil {
		return fmt.Errorf("database: read legacy admin recovery keys: %w", err)
	}
	for rows.Next() {
		var entry legacyRecoveryKey
		entry.userType = "admin"
		if err := rows.Scan(&entry.userID, &entry.keyHash, &entry.usedAt, &entry.created, &entry.state); err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: scan legacy admin recovery key: %w", err)
		}
		if owners[recoveryOwnerKey(entry.userType, entry.userID)] || entry.keyHash == "" {
			continue
		}
		entries[recoveryEntryKey(entry)] = entry
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("database: read legacy admin recovery keys: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("database: close legacy admin recovery keys: %w", err)
	}
	rows, err = db.QueryContext(ctx, `SELECT admin_id, recovery_codes, confirmed, created_at
		FROM admin_passkeys WHERE recovery_codes <> '[]'`)
	if err != nil {
		return fmt.Errorf("database: read legacy admin passkey recovery keys: %w", err)
	}
	for rows.Next() {
		var adminID int64
		var encoded string
		var confirmed int
		var created any
		if err := rows.Scan(&adminID, &encoded, &confirmed, &created); err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: scan legacy admin passkey recovery keys: %w", err)
		}
		if owners[recoveryOwnerKey("admin", adminID)] {
			continue
		}
		var hashes []string
		if err := json.Unmarshal([]byte(encoded), &hashes); err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: decode legacy admin passkey recovery keys for account %d: %w", adminID, err)
		}
		state := "pending_ack"
		if confirmed == 1 {
			state = "active"
		}
		for _, hash := range hashes {
			if hash == "" {
				continue
			}
			entry := legacyRecoveryKey{userType: "admin", userID: adminID, keyHash: hash, state: state, created: created}
			key := recoveryEntryKey(entry)
			if prior, ok := entries[key]; ok && prior.state == "active" {
				continue
			}
			entries[key] = entry
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("database: read legacy admin passkey recovery keys: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("database: close legacy admin passkey recovery keys: %w", err)
	}
	return nil
}

func collectLegacyUserRecoveryKeys(ctx context.Context, db *DB, owners map[string]bool, entries map[string]legacyRecoveryKey) error {
	queries := []struct {
		table string
		query string
	}{
		{table: "passkeys", query: `SELECT user_id, recovery_codes, confirmed, created_at FROM passkeys WHERE recovery_codes <> '[]'`},
	}
	legacyTOTPColumns, err := legacyTOTPColumns(ctx, db, legacyUserTOTPSchemaTable)
	if err != nil {
		return err
	}
	if len(legacyTOTPColumns) > 0 {
		available := make(map[string]bool, len(legacyTOTPColumns))
		for _, column := range legacyTOTPColumns {
			available[strings.ToLower(column.name)] = true
		}
		if available["recovery_codes"] && available["confirmed"] && available["user_id"] && available["created_at"] {
			queries = append(queries, struct {
				table string
				query string
			}{table: legacyUserTOTPSchemaTable, query: `SELECT user_id, recovery_codes, confirmed, created_at FROM ` + quoteSQLIdentifier(legacyUserTOTPSchemaTable) + ` WHERE recovery_codes <> '[]'`})
		}
	}
	for _, source := range queries {
		rows, err := db.QueryContext(ctx, source.query)
		if err != nil {
			return fmt.Errorf("database: read legacy user recovery keys from %s: %w", source.table, err)
		}
		for rows.Next() {
			var userID int64
			var encoded string
			var confirmed int
			var created any
			if err := rows.Scan(&userID, &encoded, &confirmed, &created); err != nil {
				_ = rows.Close()
				return fmt.Errorf("database: scan legacy user recovery keys from %s: %w", source.table, err)
			}
			if owners[recoveryOwnerKey("user", userID)] {
				continue
			}
			var hashes []string
			if err := json.Unmarshal([]byte(encoded), &hashes); err != nil {
				_ = rows.Close()
				return fmt.Errorf("database: decode legacy user recovery keys from %s for account %d: %w", source.table, userID, err)
			}
			state := "pending_ack"
			if confirmed == 1 {
				state = "active"
			}
			for _, hash := range hashes {
				if hash == "" {
					continue
				}
				entry := legacyRecoveryKey{userType: "user", userID: userID, keyHash: hash, state: state, created: created}
				key := recoveryEntryKey(entry)
				if prior, ok := entries[key]; ok && prior.state == "active" {
					continue
				}
				entries[key] = entry
			}
		}
		err = rows.Err()
		closeErr := rows.Close()
		if err != nil {
			return fmt.Errorf("database: read legacy user recovery keys from %s: %w", source.table, err)
		}
		if closeErr != nil {
			return fmt.Errorf("database: close legacy user recovery keys from %s: %w", source.table, closeErr)
		}
	}
	return nil
}

func recoveryOwnerKey(userType string, userID int64) string {
	return fmt.Sprintf("%s:%d", userType, userID)
}

func recoveryEntryKey(entry legacyRecoveryKey) string {
	return fmt.Sprintf("%s:%d:%s", entry.userType, entry.userID, entry.keyHash)
}
