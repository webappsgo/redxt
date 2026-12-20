package database

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

func TestLegacyPostgresTableMappingsUseCanonicalOwners(t *testing.T) {
	mappings := legacyPostgresTableMappings()
	want := map[string]string{
		"admins":         "usr_admins",
		"audit_log":      "srv_audit_log",
		"admin_sessions": "srv_admin_sessions",
		"org_data_zones": "usr_org_data_zones",
		"config":         "srv_config",
		"cluster_state":  "srv_cluster_state",
	}
	got := make(map[string]string, len(mappings))
	for _, mapping := range mappings {
		if previous, exists := got[mapping.source]; exists && previous != mapping.target {
			t.Fatalf("legacy table %q maps to both %q and %q", mapping.source, previous, mapping.target)
		}
		got[mapping.source] = mapping.target
	}
	for source, target := range want {
		if got[source] != target {
			t.Errorf("legacy table %q maps to %q, want %q", source, got[source], target)
		}
	}
}

func TestMigrateLegacySQLiteAdminSessionsIsVerifiedAndRepeatable(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	serverDB, err := OpenServer(config.Database{}, dir)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	usersDB, err := OpenUsers(config.Database{}, dir)
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	t.Cleanup(func() { _ = usersDB.Close() })
	_, err = usersDB.Exec(`CREATE TABLE admin_sessions (
		id INTEGER PRIMARY KEY,
		session_hash TEXT NOT NULL UNIQUE,
		admin_id INTEGER NOT NULL,
		ip_address TEXT NOT NULL DEFAULT '',
		user_agent TEXT NOT NULL DEFAULT '',
		two_factor_ok INTEGER NOT NULL DEFAULT 0,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		last_active_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at TIMESTAMP NOT NULL
	)`)
	if err != nil {
		t.Fatalf("create legacy admin_sessions: %v", err)
	}
	createdAt := time.Date(2026, time.November, 1, 12, 0, 0, 0, time.UTC)
	expiresAt := createdAt.Add(24 * time.Hour)
	_, err = usersDB.Exec(`INSERT INTO admin_sessions
		(id, session_hash, admin_id, ip_address, user_agent, two_factor_ok, created_at, last_active_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, 19, "session-hash", 7, "192.0.2.1", "migration-test", 1,
		FormatTime(createdAt), FormatTime(createdAt), FormatTime(expiresAt))
	if err != nil {
		t.Fatalf("insert legacy admin session: %v", err)
	}

	first, err := MigrateLegacyTableLayout(ctx, serverDB, usersDB)
	if err != nil {
		t.Fatalf("MigrateLegacyTableLayout: %v", err)
	}
	if first.TablesCopied != 1 || first.RowsCopied != 1 {
		t.Fatalf("first migration result = %+v, want one table and row", first)
	}
	var id, adminID, twoFactor int
	var hash, ip, agent, created, lastActive, expires string
	err = serverDB.QueryRow(`SELECT id, session_hash, admin_id, ip_address, user_agent, two_factor_ok, created_at, last_active_at, expires_at
		FROM admin_sessions WHERE session_hash = ?`, "session-hash").Scan(&id, &hash, &adminID, &ip, &agent, &twoFactor, &created, &lastActive, &expires)
	if err != nil {
		t.Fatalf("read copied admin session: %v", err)
	}
	if id != 19 || hash != "session-hash" || adminID != 7 || ip != "192.0.2.1" || agent != "migration-test" || twoFactor != 1 ||
		!ScanTime(created).Equal(createdAt) || !ScanTime(lastActive).Equal(createdAt) || !ScanTime(expires).Equal(expiresAt) {
		t.Fatalf("copied admin session = (%d, %q, %d, %q, %q, %d, %q, %q, %q)", id, hash, adminID, ip, agent, twoFactor, created, lastActive, expires)
	}
	var legacyCount int
	if err := usersDB.QueryRow(`SELECT COUNT(*) FROM admin_sessions`).Scan(&legacyCount); err != nil || legacyCount != 1 {
		t.Fatalf("legacy sessions after copy = %d, error %v; source row must remain", legacyCount, err)
	}

	second, err := MigrateLegacyTableLayout(ctx, serverDB, usersDB)
	if err != nil {
		t.Fatalf("repeat MigrateLegacyTableLayout: %v", err)
	}
	if second.TablesCopied != 0 || second.RowsCopied != 0 {
		t.Fatalf("repeat migration result = %+v, want no newly copied table or row", second)
	}
}

func TestMigrateLegacySQLiteAdminSessionsRejectsConflictWithoutChangingRows(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	serverDB, err := OpenServer(config.Database{}, dir)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	usersDB, err := OpenUsers(config.Database{}, dir)
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	t.Cleanup(func() { _ = usersDB.Close() })
	legacySchema := `CREATE TABLE admin_sessions (
		id INTEGER PRIMARY KEY, session_hash TEXT NOT NULL UNIQUE, admin_id INTEGER NOT NULL,
		ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '', two_factor_ok INTEGER NOT NULL DEFAULT 0,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_active_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at TIMESTAMP NOT NULL
	)`
	if _, err := usersDB.Exec(legacySchema); err != nil {
		t.Fatalf("create legacy admin_sessions: %v", err)
	}
	if _, err := usersDB.Exec(`INSERT INTO admin_sessions (id, session_hash, admin_id, user_agent, expires_at) VALUES (1, 'collision', 3, 'source', '2026-12-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert legacy session: %v", err)
	}
	if _, err := serverDB.Exec(`CREATE TABLE admin_sessions (
		id INTEGER PRIMARY KEY, session_hash TEXT NOT NULL UNIQUE, admin_id INTEGER NOT NULL,
		ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '', two_factor_ok INTEGER NOT NULL DEFAULT 0,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_active_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at TIMESTAMP NOT NULL
	)`); err != nil {
		t.Fatalf("create canonical admin_sessions: %v", err)
	}
	if _, err := serverDB.Exec(`INSERT INTO admin_sessions (id, session_hash, admin_id, user_agent, expires_at) VALUES (1, 'collision', 3, 'different', '2026-12-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert conflicting canonical session: %v", err)
	}
	if _, err := MigrateLegacyTableLayout(ctx, serverDB, usersDB); err == nil {
		t.Fatal("MigrateLegacyTableLayout succeeded with conflicting session data")
	}
	var got string
	if err := serverDB.QueryRow(`SELECT user_agent FROM admin_sessions WHERE session_hash = 'collision'`).Scan(&got); err != nil || got != "different" {
		t.Fatalf("conflicting canonical value = %q, error %v; migration must not overwrite it", got, err)
	}
	var legacyCount int
	if err := usersDB.QueryRow(`SELECT COUNT(*) FROM admin_sessions`).Scan(&legacyCount); err != nil || legacyCount != 1 {
		t.Fatalf("legacy session count = %d, error %v; migration must preserve source", legacyCount, err)
	}
}

func TestMigrateLegacyTableLayoutRequiresSeparateSQLiteFiles(t *testing.T) {
	db, err := OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := MigrateLegacyTableLayout(context.Background(), db, db); err == nil {
		t.Fatal("MigrateLegacyTableLayout accepted one SQLite file for both stores")
	}
}
