package database

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const userSessionsMigrationTable = `CREATE TABLE user_sessions_migration (
	id TEXT PRIMARY KEY,
	token_hash TEXT NOT NULL UNIQUE,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	source TEXT NOT NULL DEFAULT 'local',
	idp_sid TEXT,
	idp_sub TEXT,
	ip_address TEXT NOT NULL DEFAULT '',
	user_agent TEXT,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	last_active INTEGER NOT NULL,
	two_factor_ok INTEGER NOT NULL DEFAULT 0
)`

// migrateUserSessions upgrades the historical integer-keyed session table in
// one transaction and preserves all authenticated sessions and MFA state.
func migrateUserSessions(ctx context.Context, db *DB) error {
	ctx, cancel := withTimeout(ctx, TimeoutMigration)
	defer cancel()

	columns, err := userSessionColumns(ctx, db)
	if err != nil {
		return err
	}
	if columns["token_hash"] && columns["last_active"] && columns["id"] {
		return nil
	}
	if !columns["id"] {
		return nil
	}
	if (!columns["session_hash"] && !columns["token_hash"]) || !columns["user_id"] || !columns["expires_at"] {
		return errors.New("database: user_sessions has an unrecognized legacy shape; migration left it untouched")
	}

	var conn *sql.Conn
	if db.Driver() == DriverSQLite || db.Driver() == DriverLibSQL {
		conn, err = db.Conn(ctx)
		if err != nil {
			return fmt.Errorf("database: user_sessions migration: acquire connection: %w", err)
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
			return fmt.Errorf("database: user_sessions migration: disable foreign keys: %w", err)
		}
		defer func() { _, _ = conn.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`) }()
	}

	var tx *sql.Tx
	if conn != nil {
		tx, err = conn.BeginTx(ctx, nil)
	} else {
		tx, err = db.BeginTx(ctx, nil)
	}
	if err != nil {
		return fmt.Errorf("database: user_sessions migration: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if db.Driver() == DriverPostgres {
		_, err = tx.ExecContext(ctx, `DROP TABLE IF EXISTS user_sessions_migration`)
		if err == nil {
			_, err = tx.ExecContext(ctx, postgresSchemaStatement(userSessionsMigrationTable))
		}
	} else {
		_, err = tx.ExecContext(ctx, `DROP TABLE IF EXISTS user_sessions_migration`)
		if err == nil {
			_, err = tx.ExecContext(ctx, userSessionsMigrationTable)
		}
	}
	if err != nil {
		return fmt.Errorf("database: user_sessions migration: create target: %w", err)
	}

	selectColumns := []string{"id", "user_id", "expires_at"}
	for _, name := range []string{"session_hash", "token_hash", "source", "idp_sid", "idp_sub", "ip_address", "user_agent", "created_at", "last_active_at", "last_active", "two_factor_ok"} {
		if columns[name] {
			selectColumns = append(selectColumns, name)
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+strings.Join(selectColumns, ", ")+` FROM user_sessions ORDER BY id`)
	if err != nil {
		return fmt.Errorf("database: user_sessions migration: read legacy rows: %w", err)
	}
	var endedWithoutToken int64
	for rows.Next() {
		values := make([]any, len(selectColumns))
		dest := make([]any, len(selectColumns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: user_sessions migration: scan row: %w", err)
		}
		legacy := make(map[string]any, len(selectColumns))
		for i, name := range selectColumns {
			legacy[name] = values[i]
		}
		tokenValue := legacy["session_hash"]
		if strings.TrimSpace(stringValue(tokenValue, "")) == "" {
			tokenValue = legacy["token_hash"]
		}
		if strings.TrimSpace(stringValue(tokenValue, "")) == "" {
			endedWithoutToken++
			continue
		}
		tokenHash, err := preserveOrHashSessionToken(tokenValue)
		if err != nil {
			_ = rows.Close()
			return err
		}
		id, err := newUserSessionID()
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: user_sessions migration: generate ID: %w", err)
		}
		userID, err := integerValue(legacy["user_id"])
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: user_sessions migration: invalid user ID: %w", err)
		}
		createdAt, err := legacySessionTime(legacy["created_at"], true)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: user_sessions migration: invalid created_at: %w", err)
		}
		lastValue := legacy["last_active"]
		if lastValue == nil {
			lastValue = legacy["last_active_at"]
		}
		lastActive, err := legacySessionTime(lastValue, true)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: user_sessions migration: invalid last_active: %w", err)
		}
		expiresAt, err := legacySessionTime(legacy["expires_at"], false)
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: user_sessions migration: invalid expires_at: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO user_sessions_migration (id, token_hash, user_id, source, idp_sid, idp_sub, ip_address, user_agent, created_at, expires_at, last_active, two_factor_ok) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, tokenHash, userID, stringValue(legacy["source"], "local"), nullableString(legacy["idp_sid"]), nullableString(legacy["idp_sub"]), stringValue(legacy["ip_address"], ""), nullableString(legacy["user_agent"]), createdAt, expiresAt, lastActive, intValue(legacy["two_factor_ok"]))
		if err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: user_sessions migration: copy row: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("database: user_sessions migration: iterate rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("database: user_sessions migration: close rows: %w", err)
	}
	var oldCount, newCount int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_sessions`).Scan(&oldCount); err != nil {
		return fmt.Errorf("database: user_sessions migration: count source: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_sessions_migration`).Scan(&newCount); err != nil {
		return fmt.Errorf("database: user_sessions migration: count target: %w", err)
	}
	if oldCount != newCount+endedWithoutToken {
		return fmt.Errorf("database: user_sessions migration: row count mismatch (%d source, %d target, %d ended without tokens)", oldCount, newCount, endedWithoutToken)
	}
	if db.Driver() == DriverPostgres {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE user_sessions RENAME TO user_sessions_adopted`); err != nil {
			return fmt.Errorf("database: user_sessions migration: rename source: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE user_sessions_migration RENAME TO user_sessions`); err != nil {
			return fmt.Errorf("database: user_sessions migration: install target: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DROP TABLE user_sessions_adopted`); err != nil {
			return fmt.Errorf("database: user_sessions migration: remove source: %w", err)
		}
	} else {
		if _, err := tx.ExecContext(ctx, `DROP TABLE user_sessions`); err != nil {
			return fmt.Errorf("database: user_sessions migration: remove source: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE user_sessions_migration RENAME TO user_sessions`); err != nil {
			return fmt.Errorf("database: user_sessions migration: install target: %w", err)
		}
	}
	if db.Driver() == DriverSQLite || db.Driver() == DriverLibSQL {
		fkRows, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
		if err != nil {
			return fmt.Errorf("database: user_sessions migration: foreign key check: %w", err)
		}
		if fkRows.Next() {
			_ = fkRows.Close()
			return errors.New("database: user_sessions migration: foreign key check failed")
		}
		if err := fkRows.Err(); err != nil {
			_ = fkRows.Close()
			return fmt.Errorf("database: user_sessions migration: foreign key check: %w", err)
		}
		_ = fkRows.Close()
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id)`); err != nil {
		return fmt.Errorf("database: user_sessions migration: create user index: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_user_sessions_source ON user_sessions(source)`); err != nil {
		return fmt.Errorf("database: user_sessions migration: create source index: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_user_sessions_idp ON user_sessions(source, idp_sid, idp_sub)`); err != nil {
		return fmt.Errorf("database: user_sessions migration: create IdP index: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at)`); err != nil {
		return fmt.Errorf("database: user_sessions migration: create expiry index: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("database: user_sessions migration: commit: %w", err)
	}
	return nil
}

func userSessionColumns(ctx context.Context, db *DB) (map[string]bool, error) {
	columns := make(map[string]bool)
	if db.Driver() == DriverPostgres {
		rows, err := db.QueryContext(ctx, `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'usr_user_sessions'`)
		if err != nil {
			return nil, fmt.Errorf("database: user_sessions migration: inspect columns: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return nil, err
			}
			columns[name] = true
		}
		return columns, rows.Err()
	}
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(user_sessions)`)
	if err != nil {
		return nil, fmt.Errorf("database: user_sessions migration: inspect columns: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &pk); err != nil {
			return nil, err
		}
		columns[name] = true
	}
	return columns, rows.Err()
}

func preserveOrHashSessionToken(value any) (string, error) {
	raw := strings.TrimSpace(stringValue(value, ""))
	if raw == "" {
		return "", errors.New("database: user_sessions migration: legacy row has no token to preserve")
	}
	if len(raw) == sha256.Size*2 {
		if _, err := hex.DecodeString(raw); err == nil {
			return strings.ToLower(raw), nil
		}
	}
	digest := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(digest[:]), nil
}

func newUserSessionID() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return "usess_" + hex.EncodeToString(value[:]), nil
}

func legacySessionTime(value any, allowMissing bool) (int64, error) {
	if value == nil && allowMissing {
		return time.Now().UTC().Unix(), nil
	}
	if n, err := integerValue(value); err == nil {
		return n, nil
	}
	t := ScanTime(value)
	if t.IsZero() {
		if text, ok := value.(string); ok {
			if parsed, err := time.Parse("2006-01-02 15:04:05", text); err == nil {
				return parsed.UTC().Unix(), nil
			}
			if parsed, err := time.Parse(time.RFC3339Nano, text); err == nil {
				return parsed.UTC().Unix(), nil
			}
		}
		return 0, errors.New("timestamp is empty or unrecognized")
	}
	return t.UTC().Unix(), nil
}

func integerValue(value any) (int64, error) {
	switch v := value.(type) {
	case int64:
		return v, nil
	case int:
		return int64(v), nil
	case []byte:
		return strconv.ParseInt(string(v), 10, 64)
	case string:
		return strconv.ParseInt(v, 10, 64)
	default:
		return 0, fmt.Errorf("unexpected integer type %T", value)
	}
}

func stringValue(value any, fallback string) string {
	if value == nil {
		return fallback
	}
	switch v := value.(type) {
	case string:
		return v
	case []byte:
		return string(v)
	default:
		return fmt.Sprint(v)
	}
}

func nullableString(value any) any {
	if value == nil {
		return nil
	}
	value = stringValue(value, "")
	if value == "" {
		return nil
	}
	return value
}

func intValue(value any) int64 {
	n, err := integerValue(value)
	if err != nil {
		return 0
	}
	return n
}
