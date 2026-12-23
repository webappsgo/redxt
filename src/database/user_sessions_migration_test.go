package database

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func TestEnsureUsersSchemaCreatesCanonicalUserSessions(t *testing.T) {
	db := openTestDB(t)
	if err := EnsureUsersSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	columns, err := userSessionColumns(context.Background(), db)
	if err != nil {
		t.Fatalf("inspect user_sessions: %v", err)
	}
	for _, name := range []string{"id", "token_hash", "user_id", "source", "idp_sid", "idp_sub", "ip_address", "user_agent", "created_at", "expires_at", "last_active", "two_factor_ok"} {
		if !columns[name] {
			t.Errorf("canonical user_sessions is missing %q", name)
		}
	}
	if columns["session_hash"] || columns["last_active_at"] {
		t.Fatal("fresh user_sessions contains legacy columns")
	}
}

func TestUsersSchemaAddsSessionColumnsBeforeIdPIndex(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`CREATE TABLE user_sessions (
		id TEXT PRIMARY KEY,
		token_hash TEXT NOT NULL UNIQUE,
		user_id INTEGER NOT NULL,
		ip_address TEXT NOT NULL DEFAULT '',
		user_agent TEXT,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		expires_at INTEGER NOT NULL,
		last_active INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
		two_factor_ok INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		t.Fatalf("create legacy user_sessions: %v", err)
	}
	if err := ensureSchema(ctx, db, "users", usersTables, usersUpdates); err != nil {
		t.Fatalf("ensure users schema with legacy session columns: %v", err)
	}
	columns, err := userSessionColumns(ctx, db)
	if err != nil {
		t.Fatalf("inspect user_sessions: %v", err)
	}
	for _, name := range []string{"source", "idp_sid", "idp_sub"} {
		if !columns[name] {
			t.Errorf("user_sessions is missing migrated column %q", name)
		}
	}
	var indexCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_user_sessions_idp'`).Scan(&indexCount); err != nil {
		t.Fatalf("inspect IdP index: %v", err)
	}
	if indexCount != 1 {
		t.Fatalf("IdP index count = %d, want 1", indexCount)
	}
}

func TestMigrateUserSessionsPreservesRowsAndIsIdempotent(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	for _, statement := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY)`,
		`INSERT INTO users (id) VALUES (7)`,
		`CREATE TABLE user_sessions (
			id INTEGER PRIMARY KEY,
			session_hash TEXT NOT NULL UNIQUE,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			ip_address TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			two_factor_ok INTEGER NOT NULL DEFAULT 0,
			source TEXT NOT NULL DEFAULT 'local',
			idp_sid TEXT NOT NULL DEFAULT '',
			idp_sub TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL,
			last_active_at TIMESTAMP NOT NULL,
			expires_at TIMESTAMP NOT NULL
		)`,
		`INSERT INTO user_sessions VALUES (19, 'raw-cookie-value', 7, '203.0.113.17', 'browser-agent', 1, 'oidc:example', 'sid-1', 'sub-1', '2026-01-02 03:04:05', '2026-01-03 04:05:06', '2026-01-10 03:04:05')`,
		`INSERT INTO user_sessions VALUES (20, '', 7, '203.0.113.18', 'expired-browser', 0, 'local', '', '', '2026-01-02 03:04:05', '2026-01-03 04:05:06', '2026-01-10 03:04:05')`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatalf("setup statement failed: %v", err)
		}
	}
	if err := migrateUserSessions(ctx, db); err != nil {
		t.Fatalf("migrateUserSessions: %v", err)
	}
	var id, tokenHash, source, sid, sub, ip, agent string
	var userID, createdAt, lastActive, expiresAt int64
	var twoFactor int
	if err := db.QueryRowContext(ctx, `SELECT id, token_hash, user_id, source, idp_sid, idp_sub, ip_address, user_agent, created_at, last_active, expires_at, two_factor_ok FROM user_sessions`).Scan(&id, &tokenHash, &userID, &source, &sid, &sub, &ip, &agent, &createdAt, &lastActive, &expiresAt, &twoFactor); err != nil {
		t.Fatalf("read migrated session: %v", err)
	}
	wantDigest := sha256.Sum256([]byte("raw-cookie-value"))
	if id == "" || len(id) < 20 {
		t.Fatalf("migration generated invalid opaque ID %q", id)
	}
	if tokenHash != hex.EncodeToString(wantDigest[:]) {
		t.Fatalf("token_hash = %q, want SHA-256 of raw legacy token", tokenHash)
	}
	if userID != 7 || source != "oidc:example" || sid != "sid-1" || sub != "sub-1" || ip != "203.0.113.17" || agent != "browser-agent" || twoFactor != 1 {
		t.Fatalf("session attributes were not preserved: user=%d source=%q sid=%q sub=%q ip=%q agent=%q two_factor=%d", userID, source, sid, sub, ip, agent, twoFactor)
	}
	wantCreated := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC).Unix()
	wantLastActive := time.Date(2026, time.January, 3, 4, 5, 6, 0, time.UTC).Unix()
	wantExpires := time.Date(2026, time.January, 10, 3, 4, 5, 0, time.UTC).Unix()
	if createdAt != wantCreated || lastActive != wantLastActive || expiresAt != wantExpires {
		t.Fatalf("timestamps were not converted to Unix seconds: created=%d last=%d expires=%d", createdAt, lastActive, expiresAt)
	}
	if err := migrateUserSessions(ctx, db); err != nil {
		t.Fatalf("repeat migration: %v", err)
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_sessions`).Scan(&count); err != nil {
		t.Fatalf("count migrated rows: %v", err)
	}
	if count != 1 {
		t.Fatalf("repeat migration kept %d rows, want 1", count)
	}
	var repeatedID, repeatedHash string
	if err := db.QueryRowContext(ctx, `SELECT id, token_hash FROM user_sessions`).Scan(&repeatedID, &repeatedHash); err != nil {
		t.Fatalf("read repeated migration row: %v", err)
	}
	if repeatedID != id || repeatedHash != tokenHash {
		t.Fatal("repeat migration changed session identity or token hash")
	}
}

func TestPreserveOrHashSessionTokenKeepsSHA256(t *testing.T) {
	want := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	got, err := preserveOrHashSessionToken(want)
	if err != nil {
		t.Fatalf("preserveOrHashSessionToken: %v", err)
	}
	if got != want {
		t.Fatalf("preserved hash = %q, want %q", got, want)
	}
}
