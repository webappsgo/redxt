package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

func TestPostgresPlaceholderQuery(t *testing.T) {
	query := `SELECT ?, '?', "?", $$?$$, $body$?$body$ /* ? /* ? */ */ -- ?
FROM records WHERE id = ? AND label = ?`
	want := `SELECT $1, '?', "?", $$?$$, $body$?$body$ /* ? /* ? */ */ -- ?
FROM records WHERE id = $2 AND label = $3`
	if got := postgresPlaceholderQuery(query); got != want {
		t.Fatalf("postgresPlaceholderQuery() = %q, want %q", got, want)
	}
}

func TestPostgresSchemaStatement(t *testing.T) {
	statement := `CREATE TABLE IF NOT EXISTS example (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		parent_id INTEGER NOT NULL REFERENCES example(id),
		payload BLOB NOT NULL,
		created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
	)`
	got := postgresSchemaStatement(statement)
	for _, want := range []string{
		"id BIGSERIAL PRIMARY KEY",
		"parent_id BIGINT NOT NULL",
		"payload BYTEA NOT NULL",
		"DEFAULT (extract(epoch from now())::bigint)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("postgresSchemaStatement() missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "AUTOINCREMENT") || strings.Contains(got, "strftime") {
		t.Fatalf("PostgreSQL schema statement retains SQLite syntax: %q", got)
	}
	if translated := postgresSchemaStatement(`UPDATE admin_passkeys SET public_id = lower(printf('%08x-0000-4000-8000-%012x', admin_id, id))`); !strings.Contains(translated, "lpad(to_hex(admin_id), 8") || !strings.Contains(translated, "lpad(to_hex(id), 12") {
		t.Fatalf("PostgreSQL migration retains SQLite printf: %q", translated)
	}

	addColumn := postgresSchemaStatement("ALTER TABLE users ADD COLUMN nickname TEXT DEFAULT ''")
	if addColumn != "ALTER TABLE users ADD COLUMN IF NOT EXISTS nickname TEXT DEFAULT ''" {
		t.Fatalf("add-column statement = %q", addColumn)
	}
	if again := postgresSchemaStatement(addColumn); again != addColumn {
		t.Fatalf("schema translation is not idempotent: %q became %q", addColumn, again)
	}
}

func TestPostgresDSN(t *testing.T) {
	t.Run("URL keeps requested TLS and socket settings", func(t *testing.T) {
		endpoint, err := url.Parse("postgresql:///redxt?host=%2Frun%2Fpostgresql&sslmode=verify-full")
		if err != nil {
			t.Fatal(err)
		}
		endpoint.User = url.UserPassword("service", "pa@ss")
		cfg := config.Database{
			URL:     endpoint.String(),
			SSLMode: "disable",
		}
		got, err := postgresDSN(cfg)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := url.Parse(got)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.User.Username() != "service" {
			t.Fatalf("username = %q", parsed.User.Username())
		}
		password, _ := parsed.User.Password()
		if password != "pa@ss" {
			t.Fatal("URL password was not preserved")
		}
		if parsed.Query().Get("host") != "/run/postgresql" || parsed.Query().Get("sslmode") != "verify-full" {
			t.Fatalf("connection query = %q", parsed.RawQuery)
		}
	})

	t.Run("fields default to TLS disabled", func(t *testing.T) {
		got, err := postgresDSN(config.Database{
			Host: "db.internal",
			Name: "redxt",
			User: "service",
		})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := url.Parse(got)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Query().Get("sslmode") != "disable" {
			t.Fatalf("sslmode = %q", parsed.Query().Get("sslmode"))
		}
		if parsed.Port() != "5432" {
			t.Fatalf("port = %q", parsed.Port())
		}
	})
}

func TestPostgresSchemasAgainstLiveServer(t *testing.T) {
	dsn := os.Getenv("REDXT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("REDXT_TEST_POSTGRES_URL is not set")
	}
	db, err := Open(config.Database{Type: DriverPostgres, URL: dsn}, t.TempDir(), ServerDBFile, "server")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatalf("ensure PostgreSQL server schema: %v", err)
	}
	if err := EnsureUsersSchema(context.Background(), db); err != nil {
		t.Fatalf("ensure PostgreSQL users schema: %v", err)
	}
	if err := EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatalf("repeat PostgreSQL server schema: %v", err)
	}
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	userResult, err := tx.ExecContext(context.Background(), `INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)`, "pg-schema-test", "pg-schema-test@example.invalid", "test-only")
	if err != nil {
		t.Fatalf("insert PostgreSQL user: %v", err)
	}
	userID, err := userResult.LastInsertId()
	if err != nil || userID < 1 {
		t.Fatalf("PostgreSQL user ID = %d, error = %v", userID, err)
	}
	orgResult, err := tx.ExecContext(context.Background(), `INSERT INTO organizations (slug, name, owner_id) VALUES (?, ?, ?)`, "pg-schema-test", "PostgreSQL Test", userID)
	if err != nil {
		t.Fatalf("insert PostgreSQL organization: %v", err)
	}
	if orgID, err := orgResult.LastInsertId(); err != nil || orgID < 1 {
		t.Fatalf("PostgreSQL organization ID = %d, error = %v", orgID, err)
	}
	emptyResult, err := tx.ExecContext(context.Background(), `INSERT INTO users (username, email, password_hash) SELECT ?, ?, ? WHERE false`, "pg-empty-insert", "pg-empty-insert@example.invalid", "test-only")
	if err != nil {
		t.Fatalf("empty PostgreSQL insert: %v", err)
	}
	if affected, err := emptyResult.RowsAffected(); err != nil || affected != 0 {
		t.Fatalf("empty PostgreSQL insert affected %d rows, error = %v", affected, err)
	}
	if id, err := emptyResult.LastInsertId(); id != 0 || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("empty PostgreSQL insert ID = %d, error = %v", id, err)
	}
}

func TestPostgresClusterSecretRevisionAgainstLiveServer(t *testing.T) {
	dsn := os.Getenv("REDXT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("REDXT_TEST_POSTGRES_URL is not set")
	}
	db, err := Open(config.Database{Type: DriverPostgres, URL: dsn}, t.TempDir(), ServerDBFile, "server")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatalf("ensure PostgreSQL server schema: %v", err)
	}
	key := fmt.Sprintf("test.cluster_secret.%d", time.Now().UnixNano())
	version, err := UpdateClusterSecrets(context.Background(), db, map[string]string{key: "enc:v1:opaque"}, nil, "node:integration-test")
	if err != nil {
		t.Fatalf("write PostgreSQL cluster secret: %v", err)
	}
	snapshot, err := ReadClusterSecrets(context.Background(), db)
	if err != nil {
		t.Fatalf("read PostgreSQL cluster secrets: %v", err)
	}
	if snapshot.Revisions[key] != version {
		t.Fatalf("cluster secret revision = %d, want %d", snapshot.Revisions[key], version)
	}
	deletedVersion, err := UpdateClusterSecrets(context.Background(), db, nil, []string{key}, "node:integration-test")
	if err != nil {
		t.Fatalf("delete PostgreSQL cluster secret: %v", err)
	}
	snapshot, err = ReadClusterSecrets(context.Background(), db)
	if err != nil {
		t.Fatalf("read PostgreSQL cluster secret tombstone: %v", err)
	}
	for _, entry := range snapshot.Entries {
		if entry.Key == key {
			t.Fatalf("deleted cluster secret %q is still present", key)
		}
	}
	if snapshot.Revisions[key] != deletedVersion || deletedVersion <= version {
		t.Fatalf("cluster secret tombstone revision = %d, want greater than %d", snapshot.Revisions[key], version)
	}
}

func TestPostgresClusterSecretAndAgentRotationAreVisibleAcrossConnections(t *testing.T) {
	dsn := os.Getenv("REDXT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("REDXT_TEST_POSTGRES_URL is not set")
	}
	ctx := context.Background()
	first, err := Open(config.Database{Type: DriverPostgres, URL: dsn}, t.TempDir(), ServerDBFile, "server")
	if err != nil {
		t.Fatal(err)
	}
	second, err := Open(config.Database{Type: DriverPostgres, URL: dsn}, t.TempDir(), ServerDBFile, "server")
	if err != nil {
		_ = first.Close()
		t.Fatal(err)
	}
	agentID := fmt.Sprintf("rotation-integration-%d", time.Now().UnixNano())
	secretKey := fmt.Sprintf("test.agent_rotation.%d", time.Now().UnixNano())
	tokenID := time.Now().UnixNano()
	defer func() {
		_, _ = ExecContext(ctx, first, TimeoutWrite, `DELETE FROM agents WHERE id = ?`, agentID)
		_, _ = UpdateClusterSecrets(ctx, first, nil, []string{secretKey}, "node:integration-test")
		_ = second.Close()
		_ = first.Close()
	}()
	if err := EnsureServerSchema(ctx, first); err != nil {
		t.Fatalf("ensure PostgreSQL server schema: %v", err)
	}
	if _, err := ExecContext(ctx, first, TimeoutWrite,
		`INSERT INTO agents (id, name, scope, token_id, status) VALUES (?, ?, 'admin', ?, 'offline')`,
		agentID, agentID, tokenID); err != nil {
		t.Fatalf("insert enrolled agent: %v", err)
	}
	batches := []AgentInstructionBatch{{AgentID: agentID, Build: []AgentInstructionBuilder{
		func(sequence uint64) ([]byte, error) {
			return []byte(fmt.Sprintf(`{"type":"key_rollover","seq":%d}`, sequence)), nil
		},
	}}}
	version, err := UpdateClusterSecretsWithAgentInstructions(ctx, first,
		map[string]string{secretKey: "enc:v1:new-signing-key"}, nil, "node:integration-test", batches)
	if err != nil {
		t.Fatalf("commit cluster key and rotation instruction: %v", err)
	}
	snapshot, err := ReadClusterSecrets(ctx, second)
	if err != nil {
		t.Fatalf("read cluster secret from second connection: %v", err)
	}
	if snapshot.Revisions[secretKey] != version {
		t.Fatalf("second connection secret revision = %d, want %d", snapshot.Revisions[secretKey], version)
	}
	instructions, err := ReadAgentInstructions(ctx, second, agentID, 0)
	if err != nil || len(instructions) != 1 || !json.Valid(instructions[0]) {
		t.Fatalf("second connection instructions = %q, %v; want one valid instruction", instructions, err)
	}
}
