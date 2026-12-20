package database

import (
	"context"
	"testing"
	"time"
)

func TestEnsureUsersSchemaMigratesLegacyEmailVerificationsForBothAccountTypes(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("initial EnsureUsersSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES (1, 'member', 'member@example.test', 'hash')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO admins (id, username, email, password_hash) VALUES (1, 'operator', 'operator@example.test', 'hash')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE email_verifications`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE email_verifications (
		id INTEGER PRIMARY KEY,
		user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		email TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		used_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at TIMESTAMP NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO email_verifications
		(id, user_id, email, token_hash, used_at, created_at, expires_at)
		VALUES (7, 1, 'pending@example.test', 'legacy-user-token', NULL, '2026-01-01 00:00:00', '2026-01-03 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO email_verifications
		(id, user_id, email, token_hash, used_at, created_at, expires_at)
		VALUES (8, 1, 'verified@example.test', 'legacy-verified-token', '2026-01-02 00:00:00', '2026-01-01 00:00:00', '2026-01-03 00:00:00')`); err != nil {
		t.Fatal(err)
	}

	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("migrate EnsureUsersSchema: %v", err)
	}
	var userType, purpose, email string
	var verified any
	if err := db.QueryRow(`SELECT user_type, purpose, email, verified_at FROM email_verifications WHERE token_hash = 'legacy-user-token'`).Scan(&userType, &purpose, &email, &verified); err != nil {
		t.Fatal(err)
	}
	if userType != "user" || purpose != "account" || email != "pending@example.test" || verified != nil {
		t.Fatalf("migrated email verification = (%q, %q, %q, %#v)", userType, purpose, email, verified)
	}
	if err := db.QueryRow(`SELECT verified_at FROM email_verifications WHERE token_hash = 'legacy-verified-token'`).Scan(&verified); err != nil {
		t.Fatal(err)
	}
	wantVerified := time.Date(2026, time.January, 2, 0, 0, 0, 0, time.UTC).Unix()
	if ScanTime(verified).Unix() != wantVerified {
		t.Fatalf("migrated verified_at = %v, want %d", verified, wantVerified)
	}
	if _, err := db.Exec(`INSERT INTO email_verifications
		(user_type, user_id, email, purpose, token_hash, expires_at)
		VALUES ('admin', 1, 'notification@example.test', 'notification', 'admin-token', '2026-01-03 00:00:00')`); err != nil {
		t.Fatalf("insert admin verification with colliding user ID: %v", err)
	}
	var rows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM email_verifications WHERE user_id = 1`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 3 {
		t.Fatalf("challenges sharing an ID across account types = %d, want 3", rows)
	}
	var legacyRows int
	if err := db.QueryRow(`SELECT COUNT(*) FROM email_verifications_legacy_v1 WHERE token_hash = 'legacy-user-token'`).Scan(&legacyRows); err != nil {
		t.Fatal(err)
	}
	if legacyRows != 1 {
		t.Fatalf("preserved legacy rows = %d, want 1", legacyRows)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("repeat EnsureUsersSchema: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM email_verifications`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 3 {
		t.Fatalf("repeated migration rows = %d, want 3", rows)
	}
}
