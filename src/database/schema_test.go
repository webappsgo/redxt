package database

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"sort"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

// createTableRE and createIndexRE extract object names from the DDL slices, so
// the tests assert against the schema as written rather than against a
// hand-maintained duplicate list that would drift the moment a table is added.
var (
	createTableRE = regexp.MustCompile(`(?i)CREATE TABLE IF NOT EXISTS ([a-z_][a-z_0-9]*)`)
	createIndexRE = regexp.MustCompile(`(?i)CREATE INDEX IF NOT EXISTS ([a-z_][a-z_0-9]*)`)
)

// declaredNames returns the object names the given DDL statements create.
func declaredNames(stmts []string, re *regexp.Regexp) []string {
	var names []string
	for _, s := range stmts {
		if m := re.FindStringSubmatch(s); m != nil {
			names = append(names, m[1])
		}
	}
	return names
}

// existingObjects reads the object names of the given type out of
// sqlite_master.
func existingObjects(t *testing.T, db *DB, kind string) map[string]bool {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = ?`, kind)
	if err != nil {
		t.Fatalf("read sqlite_master: %v", err)
	}
	defer func() { _ = rows.Close() }()

	found := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan sqlite_master: %v", err)
		}
		found[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read sqlite_master: %v", err)
	}
	return found
}

func TestEnsureServerSchema(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}

	tables := existingObjects(t, db, "table")
	for _, want := range declaredNames(serverTables, createTableRE) {
		if !tables[want] {
			t.Errorf("server.db missing table %s", want)
		}
	}
	indexes := existingObjects(t, db, "index")
	for _, want := range declaredNames(serverTables, createIndexRE) {
		if !indexes[want] {
			t.Errorf("server.db missing index %s", want)
		}
	}
	if tables["config"] || tables["config_meta"] || tables["srv_config"] || tables["srv_config_meta"] {
		t.Fatal("single-instance SQLite schema must not contain cluster config tables")
	}
	if tables["cluster_state"] || tables["srv_cluster_state"] {
		t.Fatal("single-instance SQLite schema must not contain cluster state tables")
	}
}

func TestAgentTablesLiveInServerDB(t *testing.T) {
	dir := t.TempDir()
	serverDB, err := OpenServer(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	usersDB, err := OpenUsers(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	t.Cleanup(func() { _ = usersDB.Close() })
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, serverDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if err := EnsureUsersSchema(ctx, usersDB); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	serverTables := existingObjects(t, serverDB, "table")
	usersTables := existingObjects(t, usersDB, "table")
	for _, name := range []string{"agents", "agent_metrics", "agent_policy_state", "agent_instructions"} {
		if !serverTables[name] {
			t.Errorf("server.db missing %s", name)
		}
		if usersTables[name] {
			t.Errorf("users.db unexpectedly contains %s", name)
		}
	}
}

func TestEnsureUsersSchema(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}

	tables := existingObjects(t, db, "table")
	for _, want := range declaredNames(usersTables, createTableRE) {
		if !tables[want] {
			t.Errorf("users.db missing table %s", want)
		}
	}
	indexes := existingObjects(t, db, "index")
	for _, want := range declaredNames(usersTables, createIndexRE) {
		if !indexes[want] {
			t.Errorf("users.db missing index %s", want)
		}
	}
	columns, err := db.Query(`PRAGMA table_info(users)`)
	if err != nil {
		t.Fatalf("inspect users columns: %v", err)
	}
	defer func() {
		if err := columns.Close(); err != nil {
			t.Errorf("close users columns: %v", err)
		}
	}()
	for columns.Next() {
		var cid, notNull, primary int
		var name, columnType string
		var defaultValue any
		if err := columns.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
			t.Fatalf("scan users column: %v", err)
		}
		if name == "language" {
			t.Fatal("users schema stores a preferred language; language belongs to the visitor cookie")
		}
	}
	if err := columns.Err(); err != nil {
		t.Fatalf("read users columns: %v", err)
	}
}

func TestEnsureUsersSchemaAddsQueryAnswerColumnToExistingDatabase(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("initial EnsureUsersSchema: %v", err)
	}
	if _, err := db.Exec(`DROP TABLE query_logs`); err != nil {
		t.Fatalf("drop query_logs for legacy schema setup: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE query_logs (
		id INTEGER PRIMARY KEY, org_id INTEGER, zone_id INTEGER, client_ip TEXT NOT NULL DEFAULT '',
		client_group_id INTEGER, transport TEXT NOT NULL DEFAULT 'do53', qname TEXT NOT NULL,
		qtype TEXT NOT NULL, qclass TEXT NOT NULL DEFAULT 'IN', rcode TEXT NOT NULL DEFAULT 'NOERROR',
		answer_count INTEGER NOT NULL DEFAULT 0, policy_hit TEXT NOT NULL DEFAULT '', blocklist_id INTEGER,
		dnssec_status TEXT NOT NULL DEFAULT '', upstream TEXT NOT NULL DEFAULT '',
		cache_hit INTEGER NOT NULL DEFAULT 0, latency_us INTEGER NOT NULL DEFAULT 0,
		node_id TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		retention_until TIMESTAMP)`); err != nil {
		t.Fatalf("create legacy query_logs: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO query_logs (qname, qtype) VALUES ('www.example.test.', 'A')`); err != nil {
		t.Fatalf("insert legacy query log: %v", err)
	}
	for range 2 {
		if err := EnsureUsersSchema(ctx, db); err != nil {
			t.Fatalf("EnsureUsersSchema upgrade: %v", err)
		}
	}
	var answer string
	if err := db.QueryRow(`SELECT answer_json FROM query_logs WHERE qname = 'www.example.test.'`).Scan(&answer); err != nil {
		t.Fatalf("read upgraded query answer: %v", err)
	}
	if answer != `[]` {
		t.Fatalf("upgraded answer_json = %q, want empty JSON array", answer)
	}
}

func TestEnsureUsersSchemaBackfillsCustomDomainOwner(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("initial EnsureUsersSchema: %v", err)
	}
	user, err := db.Exec(`INSERT INTO users (username, email, password_hash) VALUES ('legacy-owner', 'legacy@example.test', 'hash')`)
	if err != nil {
		t.Fatalf("insert organization owner: %v", err)
	}
	userID, err := user.LastInsertId()
	if err != nil {
		t.Fatalf("organization owner ID: %v", err)
	}
	org, err := db.Exec(`INSERT INTO organizations (name, slug, owner_id, created_at, updated_at) VALUES ('Legacy Org', 'legacy-org', ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, userID)
	if err != nil {
		t.Fatalf("insert organization: %v", err)
	}
	orgID, err := org.LastInsertId()
	if err != nil {
		t.Fatalf("organization ID: %v", err)
	}
	domain, err := db.Exec(`INSERT INTO custom_domains (owner_type, owner_id, org_id, domain) VALUES ('org', 0, ?, 'legacy.example.test')`, orgID)
	if err != nil {
		t.Fatalf("insert legacy domain ownership row: %v", err)
	}
	domainID, err := domain.LastInsertId()
	if err != nil {
		t.Fatalf("domain ID: %v", err)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("migrate custom domain owner: %v", err)
	}
	var ownerType string
	var ownerID int64
	if err := db.QueryRow(`SELECT owner_type, owner_id FROM custom_domains WHERE id = ?`, domainID).Scan(&ownerType, &ownerID); err != nil {
		t.Fatalf("read migrated domain owner: %v", err)
	}
	if ownerType != "org" || ownerID != orgID {
		t.Fatalf("migrated owner = %q/%d, want org/%d", ownerType, ownerID, orgID)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("repeat EnsureUsersSchema: %v", err)
	}
	var repeatOwnerID int64
	if err := db.QueryRow(`SELECT owner_id FROM custom_domains WHERE id = ?`, domainID).Scan(&repeatOwnerID); err != nil {
		t.Fatalf("read owner after repeated migration: %v", err)
	}
	if repeatOwnerID != orgID {
		t.Fatalf("owner after repeated migration = %d, want %d", repeatOwnerID, orgID)
	}
}

func TestEnsureUsersSchemaMigratesLegacyPasswordHistory(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`CREATE TABLE password_history (
		id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, hash TEXT NOT NULL, created_at TIMESTAMP NOT NULL
	)`); err != nil {
		t.Fatalf("create legacy password history: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO password_history (id, user_id, hash, created_at) VALUES (3, 41, 'legacy-hash', '2025-02-03 04:05:06')`); err != nil {
		t.Fatalf("insert legacy password history: %v", err)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	var kind string
	var accountID int64
	var hash string
	var createdAt int64
	if err := db.QueryRow(`SELECT account_kind, account_id, hash, created_at FROM password_history WHERE account_kind = 'user' AND account_id = 41`).Scan(&kind, &accountID, &hash, &createdAt); err != nil {
		t.Fatalf("read migrated password history: %v", err)
	}
	if kind != "user" || accountID != 41 || hash != "legacy-hash" || createdAt <= 0 {
		t.Fatalf("migrated history = (%q, %d, %q, %d), want user/41/legacy hash/epoch", kind, accountID, hash, createdAt)
	}
	if _, err := db.Exec(`INSERT INTO password_history (account_kind, account_id, hash) VALUES ('admin', 41, 'admin-hash')`); err != nil {
		t.Fatalf("insert admin history with colliding account id: %v", err)
	}
	if objects := existingObjects(t, db, "table"); objects[legacyUserPasswordHistoryTable] {
		t.Fatal("legacy password-history table remains after migration")
	}
}

func TestEnsureUsersSchemaMigratesStablePrivacySubjects(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`CREATE TABLE privacy_requests (
		id TEXT PRIMARY KEY,
		user_id INTEGER REFERENCES users(id) ON DELETE NO ACTION,
		subject_id TEXT NOT NULL,
		kind TEXT NOT NULL,
		status TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		available_at INTEGER NOT NULL,
		claimed_at INTEGER,
		claimed_by TEXT NOT NULL DEFAULT '',
		attempts INTEGER NOT NULL DEFAULT 0,
		error_code TEXT NOT NULL DEFAULT '',
		export_path TEXT NOT NULL DEFAULT '',
		export_size INTEGER NOT NULL DEFAULT 0,
		ready_at INTEGER,
		terminal_at INTEGER,
		status_capability_hash TEXT NOT NULL DEFAULT '',
		status_capability_expires_at INTEGER,
		status_capability_used_at INTEGER
	)`); err != nil {
		t.Fatalf("create legacy privacy request table: %v", err)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("initial EnsureUsersSchema: %v", err)
	}
	result, err := db.Exec(`INSERT INTO users (username, email, password_hash) VALUES ('privacy-migration', 'privacy-migration@example.test', 'hash')`)
	if err != nil {
		t.Fatalf("insert legacy privacy subject account: %v", err)
	}
	userID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read privacy account ID: %v", err)
	}
	for _, request := range []struct {
		id        string
		subjectID string
		createdAt int64
		path      string
	}{
		{id: "privacy-old-a", subjectID: "opaque-old-a", createdAt: 100, path: "exports/old-a.enc"},
		{id: "privacy-old-b", subjectID: "opaque-old-b", createdAt: 200},
	} {
		if _, err := db.Exec(`INSERT INTO privacy_requests
			(id, user_id, subject_id, kind, status, created_at, updated_at, available_at, active_key, export_path, export_size, terminal_at)
			VALUES (?, ?, ?, 'export', 'failed', ?, ?, ?, ?, ?, 7, ?)`,
			request.id, userID, request.subjectID, request.createdAt, request.createdAt, request.createdAt, "legacy-"+request.id, request.path, request.createdAt+30); err != nil {
			t.Fatalf("insert legacy privacy request %s: %v", request.id, err)
		}
	}
	if _, err := db.Exec(`DELETE FROM privacy_subjects WHERE user_id = ?`, userID); err != nil {
		t.Fatalf("clear subject mapping before migration: %v", err)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("migrate privacy subjects: %v", err)
	}
	var subjectRef string
	if err := db.QueryRow(`SELECT subject_ref FROM privacy_subjects WHERE user_id = ?`, userID).Scan(&subjectRef); err != nil || subjectRef != "opaque-old-a" {
		t.Fatalf("migrated subject reference = %q, %v", subjectRef, err)
	}
	var distinctRefs int
	if err := db.QueryRow(`SELECT COUNT(DISTINCT subject_ref) FROM privacy_requests WHERE user_id = ?`, userID).Scan(&distinctRefs); err != nil || distinctRefs != 1 {
		t.Fatalf("normalized legacy subject reference count = %d, %v", distinctRefs, err)
	}
	var legacyDataCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM privacy_requests WHERE id IN ('privacy-old-a', 'privacy-old-b') AND subject_id <> '' AND active_key <> ''`).Scan(&legacyDataCount); err != nil || legacyDataCount != 2 {
		t.Fatalf("preserved legacy request rows = %d, %v", legacyDataCount, err)
	}
	var filePath string
	var fileSize, runAfter, finishedAt int64
	var activeKey string
	if err := db.QueryRow(`SELECT file_path, file_size, run_after, finished_at, active_key FROM privacy_requests WHERE id = 'privacy-old-a'`).Scan(&filePath, &fileSize, &runAfter, &finishedAt, &activeKey); err != nil {
		t.Fatal(err)
	}
	if filePath != "exports/old-a.enc" || fileSize != 7 || runAfter != 100 || finishedAt != 130 || activeKey != "opaque-old-a:export:privacy-old-a" {
		t.Fatalf("migrated canonical privacy request fields = path %q size %d run_after %d finished_at %d active_key %q", filePath, fileSize, runAfter, finishedAt, activeKey)
	}
}

func TestFreshPrivacyRequestSchemaUsesCanonicalFieldsWithoutUserForeignKey(t *testing.T) {
	db := openTestDB(t)
	if err := EnsureUsersSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	columns, err := db.Query(`PRAGMA table_info(privacy_requests)`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = columns.Close() }()
	want := map[string]bool{"subject_ref": false, "active_key": false, "run_after": false, "file_path": false, "file_size": false, "finished_at": false, "status_hash": false, "status_expires_at": false, "status_used_at": false}
	for columns.Next() {
		var cid, notNull, primary int
		var name, columnType string
		var defaultValue any
		if err := columns.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
			t.Fatal(err)
		}
		if _, ok := want[name]; ok {
			want[name] = true
		}
	}
	if err := columns.Err(); err != nil {
		t.Fatal(err)
	}
	for name, found := range want {
		if !found {
			t.Errorf("canonical privacy_requests column %q is missing", name)
		}
	}
	fks, err := db.Query(`PRAGMA foreign_key_list(privacy_requests)`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fks.Close() }()
	for fks.Next() {
		var id, seq int
		var table, from, to, onUpdate, onDelete, match string
		if err := fks.Scan(&id, &seq, &table, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			t.Fatal(err)
		}
		if table == "users" {
			t.Fatal("fresh privacy_requests schema has a foreign key to users")
		}
	}
}

func TestEnsureUsersSchemaAddsNotificationPreferencesToExistingRows(t *testing.T) {
	db := openTestDB(t)
	if _, err := db.Exec(`CREATE TABLE user_preferences (user_id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatalf("create legacy preferences table: %v", err)
	}
	if err := EnsureUsersSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	columns, err := db.Query(`PRAGMA table_info(user_preferences)`)
	if err != nil {
		t.Fatalf("inspect user preferences columns: %v", err)
	}
	defer func() { _ = columns.Close() }()
	found := false
	for columns.Next() {
		var cid, notNull, primary int
		var name, columnType string
		var defaultValue any
		if err := columns.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
			t.Fatalf("scan user preferences column: %v", err)
		}
		if name == "notifications" {
			found = true
			if defaultValue != "'{}'" {
				t.Errorf("notifications default = %v, want '{}'", defaultValue)
			}
		}
	}
	if err := columns.Err(); err != nil {
		t.Fatalf("read user preferences columns: %v", err)
	}
	if !found {
		t.Fatal("additive migration did not create the notifications column")
	}
}

func TestEnsureUsersSchemaAddsAdminNotificationPreferencesToExistingRows(t *testing.T) {
	db := openTestDB(t)
	if _, err := db.Exec(`CREATE TABLE admin_preferences (admin_id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatalf("create legacy admin preferences table: %v", err)
	}
	if err := EnsureUsersSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	columns, err := db.Query(`PRAGMA table_info(admin_preferences)`)
	if err != nil {
		t.Fatalf("inspect admin preferences columns: %v", err)
	}
	defer func() { _ = columns.Close() }()
	found := false
	for columns.Next() {
		var cid, notNull, primary int
		var name, columnType string
		var defaultValue any
		if err := columns.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
			t.Fatalf("scan admin preferences column: %v", err)
		}
		if name == "notifications" {
			found = true
			if defaultValue != "'{}'" {
				t.Errorf("notifications default = %v, want '{}'", defaultValue)
			}
		}
	}
	if err := columns.Err(); err != nil {
		t.Fatalf("read admin preferences columns: %v", err)
	}
	if !found {
		t.Fatal("additive migration did not create admin_preferences.notifications")
	}
}

func TestAdminMFAStorageBelongsToServerAdmins(t *testing.T) {
	db := openTestDB(t)
	if err := EnsureUsersSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admins (id, username, password_hash) VALUES (71, 'mfa-admin', 'hash')`); err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO totp_secrets (user_type, user_id, secret, state) VALUES ('admin', 71, 'enc:v1:ciphertext', 'active')`); err != nil {
		t.Fatalf("insert admin TOTP enrollment: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admin_recovery_codes (admin_id, code_hash) VALUES (71, 'hash')`); err != nil {
		t.Fatalf("insert admin recovery code: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admin_passkeys (admin_id, credential_id, public_key) VALUES (71, 'credential', 'public-key')`); err != nil {
		t.Fatalf("insert admin passkey: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admin_passkey_challenges (admin_id, challenge, created_at, expires_at) VALUES (71, 'challenge', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`); err != nil {
		t.Fatalf("insert admin passkey challenge: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM admins WHERE id = 71`); err != nil {
		t.Fatalf("delete admin: %v", err)
	}
	for _, table := range []string{"admin_recovery_codes", "admin_passkeys", "admin_passkey_challenges"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE admin_id = 71`).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("%s retained %d rows after deleting its admin", table, count)
		}
	}
}

func TestRecoveryKeysUseSharedAccountScopedSchema(t *testing.T) {
	db := openTestDB(t)
	if err := EnsureUsersSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash) VALUES ('admin', 7, 'set-a', 'hash-a')`); err != nil {
		t.Fatalf("insert recovery key: %v", err)
	}
	var state string
	if err := db.QueryRow(`SELECT state FROM recovery_keys WHERE key_hash = 'hash-a'`).Scan(&state); err != nil {
		t.Fatalf("read recovery key state: %v", err)
	}
	if state != "pending_ack" {
		t.Fatalf("new recovery key state = %q, want pending_ack", state)
	}
	if _, err := db.Exec(`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash) VALUES ('user', 7, 'set-b', 'hash-a')`); err == nil {
		t.Fatal("duplicate recovery-key hash was accepted")
	}
	if _, err := db.Exec(`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state) VALUES ('user', 8, 'set-c', 'hash-c', 'unacknowledged')`); err == nil {
		t.Fatal("invalid recovery-key state was accepted")
	}
}

func TestEnsureUsersSchemaMigratesLegacyRecoveryHashesOnce(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := ensureSchema(ctx, db, "users", usersTables, usersUpdates); err != nil {
		t.Fatalf("ensure users schema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admins (id, username, password_hash) VALUES (7, 'legacy-admin', 'hash')`); err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE admin_totp_secrets (admin_id INTEGER PRIMARY KEY, secret_encrypted TEXT, confirmed INTEGER, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatalf("create legacy admin TOTP table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admin_totp_secrets (admin_id, secret_encrypted, confirmed) VALUES (7, 'enc:v1:ciphertext', 1)`); err != nil {
		t.Fatalf("insert admin TOTP: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admin_totp_secrets (admin_id, secret_encrypted, confirmed) VALUES (8, 'enc:v1:unfinished', 0)`); err != nil {
		t.Fatalf("insert pending admin TOTP: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admin_recovery_codes (admin_id, code_hash, used_at) VALUES
		(7, 'admin-unused', NULL), (7, 'admin-used', CURRENT_TIMESTAMP)`); err != nil {
		t.Fatalf("insert legacy admin recovery keys: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admin_passkeys (admin_id, credential_id, public_key, recovery_codes)
		VALUES (7, 'pending-admin-key', 'public-key', '["admin-pending"]')`); err != nil {
		t.Fatalf("insert legacy pending admin passkey recovery key: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES (9, 'legacy-user', 'legacy@example.test', 'hash')`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE legacy_totp_secrets_v1 (user_id INTEGER PRIMARY KEY, secret_encrypted TEXT, confirmed INTEGER, recovery_codes TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatalf("create legacy user TOTP table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO legacy_totp_secrets_v1 (user_id, secret_encrypted, confirmed, recovery_codes)
		VALUES (9, 'enc:v1:ciphertext', 1, '["user-a","user-b"]')`); err != nil {
		t.Fatalf("insert legacy user TOTP recovery keys: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO passkeys (user_id, credential_id, public_key, confirmed, recovery_codes)
		VALUES (9, 'legacy-credential', 'public-key', 1, '["user-a","user-c"]')`); err != nil {
		t.Fatalf("insert legacy user passkey recovery keys: %v", err)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("migrate legacy recovery keys: %v", err)
	}
	for _, owner := range []struct {
		userType string
		userID   int64
	}{
		{userType: "admin", userID: 7},
		{userType: "user", userID: 9},
	} {
		var secret, state string
		if err := db.QueryRow(`SELECT secret, state FROM totp_secrets WHERE user_type = ? AND user_id = ?`, owner.userType, owner.userID).Scan(&secret, &state); err != nil {
			t.Fatalf("read migrated %s TOTP: %v", owner.userType, err)
		}
		if secret != "enc:v1:ciphertext" || state != "active" {
			t.Errorf("migrated %s TOTP = (%q, %q)", owner.userType, secret, state)
		}
	}
	var pendingCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = 8`).Scan(&pendingCount); err != nil {
		t.Fatalf("count pending legacy TOTP: %v", err)
	}
	if pendingCount != 0 {
		t.Fatalf("pending legacy TOTP created %d active rows", pendingCount)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM recovery_keys`).Scan(&count); err != nil {
		t.Fatalf("count migrated recovery keys: %v", err)
	}
	if count != 6 {
		t.Fatalf("migrated recovery-key rows = %d, want 6 unique hashes", count)
	}
	var userCount int
	if err := db.QueryRow(`SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'user' AND user_id = 9`).Scan(&userCount); err != nil {
		t.Fatalf("count user recovery keys: %v", err)
	}
	if userCount != 3 {
		t.Fatalf("migrated user recovery-key rows = %d, want three deduplicated hashes", userCount)
	}
	var usedAt any
	if err := db.QueryRow(`SELECT used_at FROM recovery_keys WHERE key_hash = 'admin-used'`).Scan(&usedAt); err != nil {
		t.Fatalf("read migrated used key: %v", err)
	}
	if usedAt == nil {
		t.Fatal("migrated used admin key became unused")
	}
	var pendingState string
	if err := db.QueryRow(`SELECT state FROM recovery_keys WHERE key_hash = 'admin-pending'`).Scan(&pendingState); err != nil {
		t.Fatalf("read migrated pending admin key: %v", err)
	}
	if pendingState != "pending_ack" {
		t.Fatalf("migrated pending admin key state = %q, want pending_ack", pendingState)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("repeat users schema migration: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM recovery_keys`).Scan(&count); err != nil {
		t.Fatalf("count recovery keys after repeat: %v", err)
	}
	if count != 6 {
		t.Fatalf("recovery-key rows after repeat = %d, want 6", count)
	}
}

// TestEnsureSchemaIdempotent is the central guarantee of the self-creating
// schema: running it again on an already-current database is a successful
// no-op, because it runs on every single start.
func TestEnsureSchemaIdempotent(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	for i := range 3 {
		if err := EnsureServerSchema(ctx, db); err != nil {
			t.Fatalf("EnsureServerSchema run %d: %v", i+1, err)
		}
		if err := EnsureUsersSchema(ctx, db); err != nil {
			t.Fatalf("EnsureUsersSchema run %d: %v", i+1, err)
		}
	}
}

// TestSchemaTablesAreUnique catches the copy-paste failure of declaring the
// same table twice, which CREATE TABLE IF NOT EXISTS would silently swallow —
// the second definition would be ignored and its columns would never exist.
func TestSchemaTablesAreUnique(t *testing.T) {
	tests := []struct {
		name  string
		stmts []string
	}{
		{name: "server", stmts: serverTables},
		{name: "users", stmts: usersTables},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, re := range []*regexp.Regexp{createTableRE, createIndexRE} {
				seen := map[string]bool{}
				for _, n := range declaredNames(tt.stmts, re) {
					if seen[n] {
						t.Errorf("duplicate object %s", n)
					}
					seen[n] = true
				}
			}
		})
	}
}

// TestSchemaUpdatesAreAdditive enforces the PART 10 rule that the update list
// only ever adds. A DROP or a RENAME would break an existing installation, and
// an ADD COLUMN with no DEFAULT fails outright on a table that already has
// rows.
func TestSchemaUpdatesAreAdditive(t *testing.T) {
	forbidden := regexp.MustCompile(`(?i)\b(DROP|RENAME|DELETE FROM|TRUNCATE)\b`)
	addColumn := regexp.MustCompile(`(?i)ADD COLUMN`)
	hasDefault := regexp.MustCompile(`(?i)\bDEFAULT\b`)

	tests := []struct {
		name  string
		stmts []string
	}{
		{name: "server", stmts: serverUpdates},
		{name: "users", stmts: usersUpdates},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, s := range tt.stmts {
				if forbidden.MatchString(s) {
					t.Errorf("destructive update statement: %s", s)
				}
				if addColumn.MatchString(s) && !hasDefault.MatchString(s) {
					t.Errorf("added column has no DEFAULT: %s", s)
				}
			}
		})
	}
}

// TestEnsureSchemaAppliesUpdates drives ensureSchema through a real additive
// update and then re-runs it, which is the case isColumnExistsError exists to
// handle: the second run's ALTER must fail harmlessly rather than aborting
// startup.
func TestEnsureSchemaAppliesUpdates(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	tables := []string{`CREATE TABLE IF NOT EXISTS widgets (id INTEGER PRIMARY KEY)`}
	updates := []string{`ALTER TABLE widgets ADD COLUMN color TEXT NOT NULL DEFAULT 'red'`}

	for i := range 2 {
		if err := ensureSchema(ctx, db, "test", tables, updates); err != nil {
			t.Fatalf("ensureSchema run %d: %v", i+1, err)
		}
	}

	if _, err := db.Exec(`INSERT INTO widgets (id) VALUES (1)`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	var color string
	if err := db.QueryRow(`SELECT color FROM widgets WHERE id = 1`).Scan(&color); err != nil {
		t.Fatalf("select: %v", err)
	}
	if color != "red" {
		t.Errorf("color = %q, want %q", color, "red")
	}
}

func TestEnsureServerSchemaMigratesAgentPolicyState(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.Exec(`CREATE TABLE agents (
		id TEXT PRIMARY KEY, name TEXT NOT NULL, scope TEXT NOT NULL, owner_id TEXT,
		token_id INTEGER NOT NULL, interval_seconds INTEGER NOT NULL DEFAULT 60,
		update_available TEXT NOT NULL DEFAULT '', update_required INTEGER NOT NULL DEFAULT 0,
		update_required_version TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
		last_seen_at TIMESTAMP
	)`); err != nil {
		t.Fatalf("create legacy agents table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO agents (id, name, scope, token_id) VALUES ('legacy-agent', 'legacy', 'admin', 1)`); err != nil {
		t.Fatalf("insert legacy agent: %v", err)
	}
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	var policyState, networkAddresses, publicAddresses string
	if err := db.QueryRow(`SELECT policy_state, network_addresses, public_addresses FROM agents WHERE id = 'legacy-agent'`).Scan(&policyState, &networkAddresses, &publicAddresses); err != nil {
		t.Fatalf("read migrated agent policy state: %v", err)
	}
	if policyState != "ok" {
		t.Fatalf("migrated policy_state = %q, want ok", policyState)
	}
	if networkAddresses != "[]" {
		t.Fatalf("migrated network_addresses = %q, want []", networkAddresses)
	}
	if publicAddresses != "[]" {
		t.Fatalf("migrated public_addresses = %q, want []", publicAddresses)
	}
}

func TestEnsureUsersSchemaAddsExternalIdentityFields(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	for _, account := range []struct {
		table string
		id    int
	}{
		{table: "admins", id: 701},
		{table: "users", id: 702},
	} {
		var source, externalID, groups string
		var lastSync any
		query := "SELECT source, external_id, groups, last_sync FROM " + account.table + " WHERE id = ?"
		if account.table == "admins" {
			if _, err := db.Exec(`INSERT INTO admins (id, username, password_hash) VALUES (?, ?, ?)`, account.id, "admin-identity", "hash"); err != nil {
				t.Fatalf("insert admin: %v", err)
			}
		} else if _, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES (?, ?, ?, ?)`, account.id, "user-identity", "identity@example.test", "hash"); err != nil {
			t.Fatalf("insert user: %v", err)
		}
		if err := db.QueryRow(query, account.id).Scan(&source, &externalID, &groups, &lastSync); err != nil {
			t.Fatalf("read %s identity defaults: %v", account.table, err)
		}
		if source != "local" || externalID != "" || groups != "[]" || lastSync != nil {
			t.Errorf("%s identity defaults = (%q, %q, %q, %v)", account.table, source, externalID, groups, lastSync)
		}
	}
	for _, insert := range []string{
		`INSERT INTO admins (id, username, password_hash, source, external_id) VALUES (703, 'external-admin-1', 'hash', 'oidc:main', 'subject-1')`,
		`INSERT INTO users (id, username, email, password_hash, source, external_id) VALUES (704, 'external-user-1', 'external1@example.test', 'hash', 'saml:main', 'subject-1')`,
	} {
		if _, err := db.Exec(insert); err != nil {
			t.Fatalf("insert external identity: %v", err)
		}
	}
	for _, duplicate := range []string{
		`INSERT INTO admins (id, username, password_hash, source, external_id) VALUES (705, 'external-admin-2', 'hash', 'oidc:main', 'subject-1')`,
		`INSERT INTO users (id, username, email, password_hash, source, external_id) VALUES (706, 'external-user-2', 'external2@example.test', 'hash', 'saml:main', 'subject-1')`,
	} {
		if _, err := db.Exec(duplicate); err == nil {
			t.Errorf("duplicate provider identity unexpectedly succeeded: %s", duplicate)
		}
	}
}

func TestEnsureUsersSchemaMarksIncompleteSetupAdminAsPending(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("initial EnsureUsersSchema: %v", err)
	}
	result, err := db.Exec(`INSERT INTO admins (username, email, password_hash, disabled)
		VALUES ('setup-draft', 'setup@example.test', 'hash', 1)`)
	if err != nil {
		t.Fatalf("insert draft admin: %v", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read draft admin id: %v", err)
	}
	if _, err := db.Exec(`UPDATE admin_setup_state SET admin_id = ?, account_done = 1,
		setup_complete = 0 WHERE id = 1`, id); err != nil {
		t.Fatalf("mark setup as incomplete: %v", err)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema migration: %v", err)
	}
	var source string
	if err := db.QueryRow(`SELECT source FROM admins WHERE id = ?`, id).Scan(&source); err != nil {
		t.Fatalf("read migrated admin source: %v", err)
	}
	if source != "setup_pending" {
		t.Fatalf("draft admin source = %q, want setup_pending", source)
	}
}

func TestEnsureUsersSchemaMigratesLegacyAPITokens(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	_, err := db.Exec(`CREATE TABLE api_tokens (
		id INTEGER PRIMARY KEY,
		owner_type TEXT NOT NULL,
		owner_id INTEGER NOT NULL,
		name TEXT NOT NULL DEFAULT '',
		token_hash TEXT NOT NULL UNIQUE,
		token_prefix TEXT NOT NULL DEFAULT '',
		scope TEXT NOT NULL DEFAULT 'read',
		role TEXT NOT NULL DEFAULT '',
		org_id INTEGER NOT NULL DEFAULT 0,
		zone_id INTEGER NOT NULL DEFAULT 0,
		capability TEXT NOT NULL DEFAULT '',
		last_used_at TIMESTAMP,
		revoked_at TIMESTAMP,
		expires_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`)
	if err != nil {
		t.Fatalf("create legacy token table: %v", err)
	}
	_, err = db.Exec(`INSERT INTO api_tokens (owner_type, owner_id, name, token_hash,
		token_prefix, scope, role, org_id, zone_id, capability)
		VALUES ('user', 7, 'automation', 'sha256-hash', 'usr_abcd', 'read', 'viewer', 12, 3, 'records:read')`)
	if err != nil {
		t.Fatalf("insert legacy token: %v", err)
	}
	_, err = db.Exec(`INSERT INTO api_tokens (owner_type, owner_id, name, token_hash,
		token_prefix, scope) VALUES ('user', 7, 'automation', 'duplicate-hash', 'usr_efgh', 'read')`)
	if err != nil {
		t.Fatalf("insert duplicate legacy token name: %v", err)
	}
	for run := range 2 {
		if err := EnsureUsersSchema(ctx, db); err != nil {
			t.Fatalf("EnsureUsersSchema run %d: %v", run+1, err)
		}
	}
	var count int
	var ownerType, name, scope, role, prefix, capability string
	var ownerID, orgID, zoneID int64
	if err := db.QueryRow(`SELECT COUNT(*), owner_type, owner_id, name, scope, role,
		token_prefix, org_id, zone_id, capability FROM tokens WHERE token_hash = ?`,
		"sha256-hash").Scan(&count, &ownerType, &ownerID, &name, &scope, &role,
		&prefix, &orgID, &zoneID, &capability); err != nil {
		t.Fatalf("read migrated token: %v", err)
	}
	if count != 1 || ownerType != "user" || ownerID != 7 || name != "automation" || scope != "read" || role != "viewer" || prefix != "usr_abcd" || orgID != 12 || zoneID != 3 || capability != "records:read" {
		t.Fatalf("migrated token = (%d, %q, %d, %q, %q, %q, %q, %d, %d, %q)", count, ownerType, ownerID, name, scope, role, prefix, orgID, zoneID, capability)
	}
	var legacyRevocation any
	if err := db.QueryRow(`SELECT revoked_at FROM api_tokens WHERE token_hash = ?`, "sha256-hash").Scan(&legacyRevocation); err != nil {
		t.Fatalf("read retired legacy token: %v", err)
	}
	if legacyRevocation == nil {
		t.Fatal("legacy token row was not retired after migration")
	}
	if _, err := db.Exec(`DELETE FROM tokens WHERE token_hash = ?`, "sha256-hash"); err != nil {
		t.Fatalf("delete unified token: %v", err)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema after token deletion: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM tokens WHERE token_hash = ?`, "sha256-hash").Scan(&count); err != nil {
		t.Fatalf("count token after deletion: %v", err)
	}
	if count != 0 {
		t.Fatalf("deleted unified token was restored %d time(s)", count)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM tokens WHERE token_hash = ?`, "duplicate-hash").Scan(&count); err != nil {
		t.Fatalf("count duplicate token after migration: %v", err)
	}
	if count != 0 {
		t.Fatalf("duplicate legacy token name was migrated %d time(s)", count)
	}
}

func TestEnsureUsersSchemaMigratesLegacyTOTPColumns(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("initial EnsureUsersSchema: %v", err)
	}
	for _, stmt := range []string{
		`ALTER TABLE admins ADD COLUMN totp_secret TEXT`,
		`ALTER TABLE admins ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN two_factor_enabled INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN two_factor_secret TEXT`,
		`ALTER TABLE users ADD COLUMN totp_key_version INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE admins ADD COLUMN totp_recovery_codes TEXT`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("add legacy TOTP column: %v", err)
		}
	}
	if _, err := db.Exec(`INSERT INTO admins (id, username, password_hash, totp_secret, totp_enabled, totp_recovery_codes)
		VALUES (501, 'legacy-admin', 'hash', 'enc:v1:admin-secret', 1, 'legacy-codes')`); err != nil {
		t.Fatalf("insert legacy admin: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admins (id, username, password_hash, totp_secret, totp_enabled)
		VALUES (504, 'legacy-disabled-admin', 'hash', 'unfinished-secret', 0)`); err != nil {
		t.Fatalf("insert disabled legacy admin: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO users (id, username, email, password_hash, two_factor_enabled, two_factor_secret, totp_key_version)
		VALUES (501, 'legacy-user', 'legacy@example.test', 'hash', 1, 'enc:v1:user-secret', 3)`); err != nil {
		t.Fatalf("insert legacy user: %v", err)
	}
	for run := range 2 {
		if err := EnsureUsersSchema(ctx, db); err != nil {
			t.Fatalf("EnsureUsersSchema run %d: %v", run+1, err)
		}
	}
	var adminSecret string
	var adminState string
	if err := db.QueryRow(`SELECT secret, state FROM totp_secrets WHERE user_type = 'admin' AND user_id = 501`).Scan(&adminSecret, &adminState); err != nil {
		t.Fatalf("read migrated admin TOTP: %v", err)
	}
	if adminSecret != "enc:v1:admin-secret" || adminState != "active" {
		t.Fatalf("migrated admin TOTP = (%q, %q)", adminSecret, adminState)
	}
	var userSecret string
	var userState string
	if err := db.QueryRow(`SELECT secret, state FROM totp_secrets WHERE user_type = 'user' AND user_id = 501`).Scan(&userSecret, &userState); err != nil {
		t.Fatalf("read migrated user TOTP: %v", err)
	}
	if userSecret != "enc:v1:user-secret" || userState != "active" {
		t.Fatalf("migrated user TOTP = (%q, %q)", userSecret, userState)
	}
	for _, source := range []struct {
		table string
		query string
		args  []any
	}{
		{table: "admins", query: `SELECT totp_secret, totp_enabled FROM admins WHERE id = 501`},
		{table: "users", query: `SELECT two_factor_secret, two_factor_enabled FROM users WHERE id = 501`},
	} {
		var secret any
		var flag int
		if err := db.QueryRow(source.query, source.args...).Scan(&secret, &flag); err != nil {
			t.Fatalf("read emptied legacy TOTP columns from %s: %v", source.table, err)
		}
		if secret != nil || flag != 0 {
			t.Errorf("legacy TOTP columns on %s were not emptied: (%v, %d)", source.table, secret, flag)
		}
	}
	var recoveryCodes string
	if err := db.QueryRow(`SELECT totp_recovery_codes FROM admins WHERE id = 501`).Scan(&recoveryCodes); err != nil {
		t.Fatalf("read legacy recovery codes: %v", err)
	}
	if recoveryCodes != "legacy-codes" {
		t.Fatalf("legacy recovery codes = %q, want preserved value", recoveryCodes)
	}
	var disabledSecrets int
	if err := db.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = 504`).Scan(&disabledSecrets); err != nil {
		t.Fatalf("count disabled TOTP credentials: %v", err)
	}
	if disabledSecrets != 0 {
		t.Fatalf("disabled TOTP setup created %d credential rows", disabledSecrets)
	}
	var disabledSecret sql.NullString
	if err := db.QueryRow(`SELECT totp_secret FROM admins WHERE id = 504`).Scan(&disabledSecret); err != nil {
		t.Fatalf("read emptied disabled secret: %v", err)
	}
	if disabledSecret.Valid && disabledSecret.String != "" {
		t.Fatalf("disabled legacy secret = %q, want empty", disabledSecret.String)
	}
}

func TestEnsureUsersSchemaEncryptsPlaintextLegacyTOTPValues(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("initial EnsureUsersSchema: %v", err)
	}
	for _, stmt := range []string{
		`ALTER TABLE admins ADD COLUMN two_factor_secret TEXT`,
		`ALTER TABLE admins ADD COLUMN two_factor_enabled INTEGER NOT NULL DEFAULT 0`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("add legacy TOTP column: %v", err)
		}
	}
	if _, err := db.Exec(`INSERT INTO admins (id, username, password_hash, two_factor_secret, two_factor_enabled)
		VALUES (505, 'legacy-plaintext-admin', 'hash', 'plaintext-seed', 1)`); err != nil {
		t.Fatalf("insert plaintext legacy TOTP: %v", err)
	}
	if err := EnsureUsersSchema(ctx, db); err == nil {
		t.Fatal("EnsureUsersSchema migrated a plaintext TOTP seed without an encryption key")
	}
	var preserved string
	if err := db.QueryRow(`SELECT two_factor_secret FROM admins WHERE id = 505`).Scan(&preserved); err != nil {
		t.Fatalf("read preserved plaintext legacy TOTP: %v", err)
	}
	if preserved != "plaintext-seed" {
		t.Fatalf("legacy plaintext seed = %q, want it preserved after failed migration", preserved)
	}

	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("generate encryption key: %v", err)
	}
	cipher, err := security.NewCipher(key, 4)
	if err != nil {
		t.Fatalf("create encryption cipher: %v", err)
	}
	encrypt := func(value string) (string, int, error) {
		encoded, err := cipher.EncryptString(value)
		return encoded, cipher.Version(), err
	}
	if err := EnsureUsersSchema(ctx, db, encrypt); err != nil {
		t.Fatalf("EnsureUsersSchema with encryption key: %v", err)
	}
	var encoded string
	var state string
	if err := db.QueryRow(`SELECT secret, state FROM totp_secrets WHERE user_type = 'admin' AND user_id = 505`).Scan(&encoded, &state); err != nil {
		t.Fatalf("read encrypted TOTP: %v", err)
	}
	if state != "active" {
		t.Fatalf("TOTP state = %q, want active", state)
	}
	decoded, err := cipher.DecryptString(DecodeTOTPSecret(encoded))
	if err != nil || decoded != "plaintext-seed" {
		t.Fatalf("decrypt migrated TOTP = %q, %v", decoded, err)
	}
}

func TestEnsureUsersSchemaKeepsUnrecognizedLegacyTOTPValues(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("initial EnsureUsersSchema: %v", err)
	}
	if _, err := db.Exec(`ALTER TABLE admins ADD COLUMN totp_unrecognized TEXT`); err != nil {
		t.Fatalf("add unrecognized legacy TOTP column: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admins (id, username, password_hash, totp_unrecognized)
		VALUES (503, 'legacy-unrecognized', 'hash', 'preserve-me')`); err != nil {
		t.Fatalf("insert legacy admin: %v", err)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema with an unrecognized populated TOTP column: %v", err)
	}
	var legacyValue string
	if err := db.QueryRow(`SELECT totp_unrecognized FROM admins WHERE id = 503`).Scan(&legacyValue); err != nil {
		t.Fatalf("read retained legacy TOTP value: %v", err)
	}
	if legacyValue != "preserve-me" {
		t.Fatalf("legacy TOTP value = %q, want preserved value", legacyValue)
	}
	var migrated int
	if err := db.QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = 503`).Scan(&migrated); err != nil {
		t.Fatalf("count migrated credentials: %v", err)
	}
	if migrated != 0 {
		t.Fatalf("unrecognized TOTP fields created %d credential rows", migrated)
	}
}

// TestEnsureSchemaRollsBack checks that a failed create phase leaves nothing
// behind, so a start that fails halfway does not leave a partially built
// database that the next start would consider complete.
func TestEnsureSchemaRollsBack(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	tables := []string{
		`CREATE TABLE IF NOT EXISTS good (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE IF NOT EXISTS bad (this is not valid sql`,
	}
	if err := ensureSchema(ctx, db, "test", tables, nil); err == nil {
		t.Fatal("ensureSchema succeeded on invalid DDL, want error")
	}

	got := existingObjects(t, db, "table")
	if got["good"] {
		t.Error("table good survived a rolled-back schema run")
	}
}

func TestIsColumnExistsError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "sqlite duplicate column", err: errors.New("duplicate column name: color"), want: true},
		{name: "mysql capitalized", err: errors.New("Error 1060: Duplicate column name 'color'"), want: true},
		{name: "postgres already exists", err: errors.New(`pq: column "color" of relation "widgets" already exists`), want: true},
		{name: "mixed case", err: errors.New("DUPLICATE COLUMN NAME"), want: true},
		{name: "wrapped", err: errors.New("database: schema test: duplicate column name: color"), want: true},
		{name: "unrelated syntax error", err: errors.New(`near "widgts": syntax error`), want: false},
		{name: "no such table", err: errors.New("no such table: widgets"), want: false},
		{name: "disk full", err: errors.New("database or disk is full"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isColumnExistsError(tt.err); got != tt.want {
				t.Errorf("isColumnExistsError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

// TestForeignKeysEnforced confirms the foreign_keys pragma is live against the
// real schema: an organization_members row for a user that does not exist must
// be rejected, not silently stored.
func TestForeignKeysEnforced(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	_, err := db.Exec(`INSERT INTO organization_members (org_id, user_id, role) VALUES (1, 1, 'viewer')`)
	if err == nil {
		t.Fatal("insert with dangling foreign keys succeeded, want rejection")
	}
}

// TestSchemaTablesAreOrderedForForeignKeys catches a table that references
// another one declared later in the same slice. With foreign_keys enabled that
// ordering is fragile, so the create order must always place a referenced
// table first.
func TestSchemaTablesAreOrderedForForeignKeys(t *testing.T) {
	refRE := regexp.MustCompile(`(?i)REFERENCES ([a-z_]+)\s*\(`)

	tests := []struct {
		name  string
		stmts []string
	}{
		{name: "server", stmts: serverTables},
		{name: "users", stmts: usersTables},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			created := map[string]bool{}
			for _, s := range tt.stmts {
				m := createTableRE.FindStringSubmatch(s)
				if m == nil {
					continue
				}
				table := m[1]
				for _, ref := range refRE.FindAllStringSubmatch(s, -1) {
					target := ref[1]
					if target == table {
						continue
					}
					if !created[target] {
						t.Errorf("table %s references %s, which is created later", table, target)
					}
				}
				created[table] = true
			}
		})
	}
}

// TestServerAndUsersTablesDoNotOverlap guards the two-file split: a table
// defined in both databases would give the application two copies of the same
// data with no way to tell which one is authoritative.
func TestServerAndUsersTablesDoNotOverlap(t *testing.T) {
	server := declaredNames(serverTables, createTableRE)
	users := map[string]bool{}
	for _, n := range declaredNames(usersTables, createTableRE) {
		users[n] = true
	}

	var overlap []string
	for _, n := range server {
		if users[n] {
			overlap = append(overlap, n)
		}
	}
	sort.Strings(overlap)
	if len(overlap) > 0 {
		t.Errorf("tables defined in both databases: %v", overlap)
	}
}
