package database

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

func TestMigrateLegacyPostgresLayoutCopiesAndPreservesSource(t *testing.T) {
	dsn := os.Getenv("REDXT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("REDXT_TEST_POSTGRES_URL is not set")
	}
	base, err := Open(config.Database{Type: DriverPostgres, URL: dsn}, t.TempDir(), ServerDBFile, "server")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = base.Close() }()

	schema := fmt.Sprintf("redxt_layout_%d", time.Now().UnixNano())
	if _, err := base.ExecContext(context.Background(), `CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("create isolated schema: %v", err)
	}
	defer func() { _, _ = base.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`) }()

	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	db, err := Open(config.Database{Type: DriverPostgres, URL: parsed.String()}, t.TempDir(), ServerDBFile, "server")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	_, err = db.ExecContext(context.Background(), `CREATE TABLE "admin_sessions" (
		id BIGINT PRIMARY KEY,
		session_hash TEXT NOT NULL UNIQUE,
		admin_id BIGINT NOT NULL,
		ip_address TEXT NOT NULL DEFAULT '',
		user_agent TEXT NOT NULL DEFAULT '',
		two_factor_ok INTEGER NOT NULL DEFAULT 0,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_active_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at TIMESTAMP NOT NULL
	)`)
	if err != nil {
		t.Fatalf("create legacy admin sessions: %v", err)
	}
	if _, err := db.ExecContext(context.Background(), `INSERT INTO "admin_sessions"
		(id, session_hash, admin_id, ip_address, user_agent, two_factor_ok, created_at, last_active_at, expires_at)
		VALUES (19, 'legacy-session', 7, '192.0.2.1', 'migration-test', 1, '2026-11-01 12:00:00', '2026-11-01 12:00:00', '2026-11-02 12:00:00')`); err != nil {
		t.Fatalf("insert legacy admin session: %v", err)
	}

	result, err := MigrateLegacyTableLayout(context.Background(), db, db)
	if err != nil {
		t.Fatalf("MigrateLegacyTableLayout: %v", err)
	}
	if result.TablesCopied != 1 || result.RowsCopied != 1 {
		t.Fatalf("migration result = %+v, want one table and row", result)
	}
	var copiedHash string
	if err := db.QueryRowContext(context.Background(), `SELECT session_hash FROM srv_admin_sessions WHERE id = 19`).Scan(&copiedHash); err != nil || copiedHash != "legacy-session" {
		t.Fatalf("canonical session hash = %q, error = %v", copiedHash, err)
	}
	var legacyRows int
	if err := db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM "admin_sessions"`).Scan(&legacyRows); err != nil || legacyRows != 1 {
		t.Fatalf("legacy source rows = %d, error = %v; migration must preserve the source", legacyRows, err)
	}
}
