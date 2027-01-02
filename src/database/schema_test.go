package database

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// createTableRE and createIndexRE extract object names from the DDL slices, so
// the tests assert against the schema as written rather than against a
// hand-maintained duplicate list that would drift the moment a table is added.
var (
	createTableRE = regexp.MustCompile(`(?i)CREATE TABLE IF NOT EXISTS ([a-z_][a-z_0-9]*)`)
	createIndexRE = regexp.MustCompile(`(?i)CREATE (?:UNIQUE )?INDEX IF NOT EXISTS ([a-z_][a-z_0-9]*)`)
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

func TestServerStateUsesCanonicalKeyValueSchema(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	if err := EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`PRAGMA table_info(server_state)`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	columns := make(map[string]bool)
	for rows.Next() {
		var index int
		var name, kind string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&index, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"key", "value", "updated_at"} {
		if !columns[required] {
			t.Errorf("server_state is missing %s column", required)
		}
	}
	if columns["id"] || columns["spec_version"] {
		t.Fatal("server_state still has legacy id/spec_version columns")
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
		var externalIDIsNull bool
		var lastSync any
		query := "SELECT source, COALESCE(external_id, ''), external_id IS NULL, groups, last_sync FROM " + account.table + " WHERE id = ?"
		if account.table == "admins" {
			if _, err := db.Exec(`INSERT INTO admins (id, username, password_hash) VALUES (?, ?, ?)`, account.id, "admin-identity", "hash"); err != nil {
				t.Fatalf("insert admin: %v", err)
			}
		} else if _, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES (?, ?, ?, ?)`, account.id, "user-identity", "identity@example.test", "hash"); err != nil {
			t.Fatalf("insert user: %v", err)
		}
		if err := db.QueryRow(query, account.id).Scan(&source, &externalID, &externalIDIsNull, &groups, &lastSync); err != nil {
			t.Fatalf("read %s identity defaults: %v", account.table, err)
		}
		if source != "local" || externalID != "" || !externalIDIsNull || groups != "[]" || lastSync != nil {
			t.Errorf("%s identity defaults = (%q, %q, null=%t, %q, %v)", account.table, source, externalID, externalIDIsNull, groups, lastSync)
		}
		if account.table == "admins" {
			if _, err := db.Exec(`INSERT INTO admins (id, username, password_hash) VALUES (707, 'admin-identity-local-2', 'hash')`); err != nil {
				t.Errorf("insert second local admin: %v", err)
			}
		} else if _, err := db.Exec(`INSERT INTO users (id, username, email, password_hash) VALUES (708, 'user-identity-local-2', 'identity-local-2@example.test', 'hash')`); err != nil {
			t.Errorf("insert second local user: %v", err)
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

func TestEnsureSchemaRollsBack(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()

	tables := []string{
		`CREATE TABLE IF NOT EXISTS good (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE IF NOT EXISTS bad (this is not valid sql`,
	}
	if err := ensureSchema(ctx, db, "test", tables); err == nil {
		t.Fatal("ensureSchema succeeded on invalid DDL, want error")
	}

	got := existingObjects(t, db, "table")
	if got["good"] {
		t.Error("table good survived a rolled-back schema run")
	}
}

func TestSchemaStatementForDriver(t *testing.T) {
	table := `CREATE TABLE IF NOT EXISTS items (
		id INTEGER PRIMARY KEY,
		key TEXT NOT NULL,
		groups TEXT NOT NULL DEFAULT '[]',
		label TEXT NOT NULL,
		payload BLOB NOT NULL,
		created_at TIMESTAMP NOT NULL DEFAULT (strftime('%s', 'now')),
		UNIQUE (key)
	)`
	index := `CREATE INDEX IF NOT EXISTS idx_items_label ON items(label)`
	indexed := schemaIndexedColumns([]string{table, index})
	tests := []struct {
		name      string
		driver    string
		statement string
		want      []string
		avoid     []string
	}{
		{name: "sqlite unchanged", driver: DriverSQLite, statement: table, want: []string{"id INTEGER PRIMARY KEY", "payload BLOB", "strftime('%s', 'now')"}},
		{name: "mysql table", driver: DriverMySQL, statement: table, want: []string{"id BIGINT AUTO_INCREMENT PRIMARY KEY", "`key` VARCHAR(255)", "`groups` LONGTEXT", "label VARCHAR(255)", "payload LONGBLOB", "DATETIME(6)", "UNIX_TIMESTAMP()"}, avoid: []string{"strftime"}},
		{name: "mysql index", driver: DriverMySQL, statement: index, want: []string{"CREATE INDEX idx_items_label ON items(label)"}, avoid: []string{"IF NOT EXISTS"}},
		{name: "mssql table", driver: DriverMSSQL, statement: table, want: []string{"IF OBJECT_ID(N'dbo.items', N'U') IS NULL", "CREATE TABLE dbo.items", "id BIGINT IDENTITY(1,1) PRIMARY KEY", "[key] NVARCHAR(255)", "[groups] NVARCHAR(MAX)", "label NVARCHAR(255)", "VARBINARY(MAX)", "DATETIME2(6)", "DATEDIFF_BIG(SECOND"}, avoid: []string{"strftime", "CREATE TABLE IF NOT EXISTS"}},
		{name: "mssql index", driver: DriverMSSQL, statement: index, want: []string{"IF NOT EXISTS (SELECT 1 FROM sys.indexes", "OBJECT_ID(N'dbo.items')", "CREATE INDEX idx_items_label ON dbo.items(label)"}, avoid: []string{"CREATE INDEX IF NOT EXISTS"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := schemaStatementForDriver(tt.driver, tt.statement, indexed)
			for _, fragment := range tt.want {
				if !strings.Contains(got, fragment) {
					t.Errorf("converted statement is missing %q: %s", fragment, got)
				}
			}
			for _, fragment := range tt.avoid {
				if strings.Contains(got, fragment) {
					t.Errorf("converted statement still contains %q: %s", fragment, got)
				}
			}
		})
	}
}

func TestMySQLColumnLevelTextKeysUseIndexableTypes(t *testing.T) {
	table := `CREATE TABLE IF NOT EXISTS inline_keys (
		key TEXT PRIMARY KEY,
		username TEXT UNIQUE,
		label TEXT NOT NULL
	)`
	got := schemaStatementForDriver(DriverMySQL, table, schemaIndexedColumns([]string{table}))
	for _, want := range []string{"`key` VARCHAR(255) PRIMARY KEY", "username VARCHAR(255) UNIQUE", "label LONGTEXT NOT NULL"} {
		if !strings.Contains(got, want) {
			t.Errorf("converted statement is missing %q: %s", want, got)
		}
	}
}

func TestMySQLSharedServerStateKeyUsesIndexableType(t *testing.T) {
	table := `CREATE TABLE IF NOT EXISTS server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL)`
	got := schemaStatementForDriver(DriverMySQL, table, schemaIndexedColumns([]string{table}))
	if !strings.Contains(got, "`key` VARCHAR(255) PRIMARY KEY") {
		t.Fatalf("converted shared table does not use an indexable key type: %s", got)
	}
}

func TestMySQLTimestampDefaultsMatchColumnPrecision(t *testing.T) {
	table := `CREATE TABLE IF NOT EXISTS app_secrets (created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`
	got := schemaStatementForDriver(DriverMySQL, table, schemaIndexedColumns([]string{table}))
	if !strings.Contains(got, "created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)") {
		t.Fatalf("converted timestamp default does not match column precision: %s", got)
	}
}

func TestMySQLNullableUniqueIndexesUseNullSemantics(t *testing.T) {
	for _, tt := range []struct {
		name      string
		statement string
		want      string
	}{
		{
			name:      "DNS client identity",
			statement: `CREATE UNIQUE INDEX IF NOT EXISTS idx_dns_client_credentials_doh_hash ON dns_client_credentials(doh_token_sha256) WHERE doh_token_sha256 IS NOT NULL`,
			want:      "ON srv_dns_client_credentials (doh_token_sha256)",
		},
		{
			name:      "external identity pair",
			statement: `CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_external_identity ON admins(source, external_id) WHERE external_id IS NOT NULL`,
			want:      "ON usr_admins (source, external_id)",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := schemaStatementForDriver(DriverMySQL, tt.statement, schemaIndexedColumns([]string{tt.statement}))
			if strings.Contains(strings.ToUpper(got), " WHERE ") {
				t.Fatalf("converted MySQL unique index retained an unsupported filter: %s", got)
			}
			if !strings.Contains(got, tt.want) {
				t.Fatalf("converted MySQL unique index lost its nullable columns: %s", got)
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

func TestResetApplicationSchemaDropsOnlyDeclaredTablesAndIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	serverDB, err := OpenServer(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = serverDB.Close() }()
	usersDB, err := OpenUsers(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	defer func() { _ = usersDB.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, serverDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if err := EnsureUsersSchema(ctx, usersDB); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	if _, err := serverDB.ExecContext(ctx, `CREATE TABLE operator_owned (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatalf("create unrelated table: %v", err)
	}
	if err := ResetApplicationSchema(ctx, serverDB); err != nil {
		t.Fatalf("reset server schema: %v", err)
	}
	if err := ResetApplicationSchema(ctx, usersDB); err != nil {
		t.Fatalf("reset users schema: %v", err)
	}
	if err := ResetApplicationSchema(ctx, serverDB); err != nil {
		t.Fatalf("repeat server reset: %v", err)
	}
	for _, table := range []struct {
		db   *DB
		name string
	}{{serverDB, "server_state"}, {usersDB, "admins"}, {usersDB, "org_dhcp_scopes"}} {
		if existingObjects(t, table.db, "table")[table.name] {
			t.Errorf("application table %s remains after reset", table.name)
		}
	}
	if !existingObjects(t, serverDB, "table")["operator_owned"] {
		t.Fatal("reset removed an unrelated table")
	}
}

func TestHasApplicationTablesDistinguishesAnEmptySQLiteDatabase(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ServerDBFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := OpenReadOnlyServer(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("open empty server database: %v", err)
	}
	defer func() { _ = db.Close() }()
	hasTables, err := HasApplicationTables(context.Background(), db)
	if err != nil {
		t.Fatalf("HasApplicationTables: %v", err)
	}
	if hasTables {
		t.Fatal("empty SQLite database was classified as an existing application store")
	}
}

func TestHasApplicationTablesIgnoresUnrelatedSQLiteTables(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenServer(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("open server database: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE operator_owned (id INTEGER PRIMARY KEY)`); err != nil {
		_ = db.Close()
		t.Fatalf("create unrelated table: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close server database: %v", err)
	}
	db, err = OpenReadOnlyServer(sqliteConfig(), dir)
	if err != nil {
		t.Fatalf("open read-only server database: %v", err)
	}
	defer func() { _ = db.Close() }()
	hasTables, err := HasApplicationTables(context.Background(), db)
	if err != nil {
		t.Fatalf("HasApplicationTables: %v", err)
	}
	if hasTables {
		t.Fatal("unrelated SQLite table was classified as application state")
	}
}
