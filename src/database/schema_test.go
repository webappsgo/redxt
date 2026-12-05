package database

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"testing"
)

// createTableRE and createIndexRE extract object names from the DDL slices, so
// the tests assert against the schema as written rather than against a
// hand-maintained duplicate list that would drift the moment a table is added.
var (
	createTableRE = regexp.MustCompile(`(?i)CREATE TABLE IF NOT EXISTS ([a-z_]+)`)
	createIndexRE = regexp.MustCompile(`(?i)CREATE INDEX IF NOT EXISTS ([a-z_]+)`)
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
	for _, name := range []string{"agents", "agent_metrics"} {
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

func TestAdminMFAStorageBelongsToServerAdmins(t *testing.T) {
	db := openTestDB(t)
	if err := EnsureUsersSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admins (id, username, password_hash) VALUES (71, 'mfa-admin', 'hash')`); err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO admin_totp_secrets (admin_id, secret_encrypted) VALUES (71, 'ciphertext')`); err != nil {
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
	for _, table := range []string{"admin_totp_secrets", "admin_recovery_codes", "admin_passkeys", "admin_passkey_challenges"} {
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
	if _, err := db.Exec(`INSERT INTO admin_totp_secrets (admin_id, secret_encrypted, confirmed) VALUES (7, 'ciphertext', 1)`); err != nil {
		t.Fatalf("insert admin TOTP: %v", err)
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
	if _, err := db.Exec(`INSERT INTO totp_secrets (user_id, secret_encrypted, confirmed, recovery_codes)
		VALUES (9, 'ciphertext', 1, '["user-a","user-b"]')`); err != nil {
		t.Fatalf("insert legacy user TOTP recovery keys: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO passkeys (user_id, credential_id, public_key, confirmed, recovery_codes)
		VALUES (9, 'legacy-credential', 'public-key', 1, '["user-a","user-c"]')`); err != nil {
		t.Fatalf("insert legacy user passkey recovery keys: %v", err)
	}
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("migrate legacy recovery keys: %v", err)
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
