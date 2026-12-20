package store

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

func TestCompletePrivacyDeletionIsAtomicAndRemovesForeignKeyOwnedRows(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "privacy-transaction", "privacy-transaction@example.test")
	registerTestPrivacyOwner(t, "privacy_test_parent", "user_id", false)
	for _, accountType := range []string{"user", "admin"} {
		if _, err := s.DB().Exec(`INSERT INTO totp_secrets (user_type, user_id, secret, state) VALUES (?, ?, 'encrypted', 'active')`, accountType, account.ID); err != nil {
			t.Fatalf("insert %s TOTP secret: %v", accountType, err)
		}
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	if _, err := s.DB().Exec(`CREATE TABLE privacy_test_parent (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`CREATE TABLE privacy_test_child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES privacy_test_parent(id), value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`INSERT INTO privacy_test_parent(id, user_id, value) VALUES (1, ?, 'parent')`, account.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`INSERT INTO privacy_test_child(id, parent_id, value) VALUES (1, 1, 'child')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreatePrivacyRequest(ctx, account.ID, "session:delete", "delete", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", now); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("request without proof = %v", err)
	}
	if _, err := s.CreateReauthProof(ctx, account.ID, "session:delete", now); err != nil {
		t.Fatal(err)
	}
	request, created, err := s.CreatePrivacyRequest(ctx, account.ID, "session:delete", "delete", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", now)
	if err != nil || !created {
		t.Fatalf("CreatePrivacyRequest = %+v, %t, %v", request, created, err)
	}
	worker := "privacy-delete-worker"
	claimed, err := s.ClaimPrivacyDeletion(ctx, worker, now.Add(24*time.Hour))
	if err != nil || claimed.ID != request.ID {
		t.Fatalf("ClaimPrivacyDeletion = %+v, %v", claimed, err)
	}
	if _, err := s.DB().Exec(`CREATE TRIGGER privacy_delete_abort BEFORE DELETE ON users WHEN OLD.id = ` + strconv.FormatInt(account.ID, 10) + ` BEGIN SELECT RAISE(ABORT, 'injected failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.CompletePrivacyDeletion(ctx, request.ID, worker, now.Add(24*time.Hour)); err == nil {
		t.Fatal("CompletePrivacyDeletion succeeded with an aborting trigger")
	}
	var childCount int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM privacy_test_child`).Scan(&childCount); err != nil || childCount != 1 {
		t.Fatalf("child row after rolled back transaction = %d, %v", childCount, err)
	}
	var status string
	if err := s.DB().QueryRow(`SELECT status FROM privacy_requests WHERE id = ?`, request.ID).Scan(&status); err != nil || status != "processing" {
		t.Fatalf("request status after rolled back transaction = %q, %v", status, err)
	}
	if _, err := s.DB().Exec(`DROP TRIGGER privacy_delete_abort`); err != nil {
		t.Fatal(err)
	}
	if err := s.CompletePrivacyDeletion(ctx, request.ID, worker, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("CompletePrivacyDeletion: %v", err)
	}
	if _, err := s.UserByID(ctx, account.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account lookup = %v", err)
	}
	var remainingTOTP int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`, account.ID).Scan(&remainingTOTP); err != nil || remainingTOTP != 1 {
		t.Fatalf("admin TOTP secret count after same-ID user deletion = %d, %v", remainingTOTP, err)
	}
	var subjectMappings int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM privacy_subjects WHERE user_id = ?`, account.ID).Scan(&subjectMappings); err != nil || subjectMappings != 0 {
		t.Fatalf("privacy subject mapping count after deletion = %d, %v", subjectMappings, err)
	}
	for _, table := range []string{"privacy_test_parent", "privacy_test_child"} {
		if err := s.DB().QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&childCount); err != nil || childCount != 0 {
			t.Fatalf("%s count = %d, %v", table, childCount, err)
		}
	}
	completed, err := s.queryPrivacyRequest(ctx, request.ID)
	if err != nil || completed.Status != "completed" || completed.UserID != 0 || completed.StatusCapabilityExpiresAt.IsZero() {
		t.Fatalf("completed request = %+v, %v", completed, err)
	}
}

func TestPrivacyDeletionOutboxRetriesServerDatabaseAgentCleanup(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	serverDB, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	s.serverDB = serverDB
	account := makeUser(t, s, "privacy-outbox", "privacy-outbox@example.test")
	if _, err := serverDB.ExecContext(ctx, `INSERT INTO agents (id, name, scope, owner_id, token_id)
		VALUES ('user-agent-1', 'worker', 'user', ?, 1)`, strconv.FormatInt(account.ID, 10)); err != nil {
		t.Fatalf("insert user agent: %v", err)
	}
	if _, err := serverDB.ExecContext(ctx, `INSERT INTO agent_metrics (agent_id, recorded_at) VALUES ('user-agent-1', '2026-12-07T00:00:00Z')`); err != nil {
		t.Fatalf("insert agent metric: %v", err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if _, err := s.CreateReauthProof(ctx, account.ID, "session:outbox", now); err != nil {
		t.Fatal(err)
	}
	request, created, err := s.CreatePrivacyRequest(ctx, account.ID, "session:outbox", "delete", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", now)
	if err != nil || !created {
		t.Fatalf("CreatePrivacyRequest = %+v, %t, %v", request, created, err)
	}
	worker := "privacy-outbox-worker"
	claimed, err := s.ClaimPrivacyDeletion(ctx, worker, now.Add(24*time.Hour))
	if err != nil || claimed.ID != request.ID {
		t.Fatalf("ClaimPrivacyDeletion = %+v, %v", claimed, err)
	}
	processAt := now.Add(24 * time.Hour)
	var outboxRows int
	if _, err := s.DB().ExecContext(ctx, `CREATE TRIGGER privacy_delete_outbox_atomic_abort BEFORE DELETE ON users
		WHEN OLD.id = `+strconv.FormatInt(account.ID, 10)+` BEGIN SELECT RAISE(ABORT, 'injected account deletion failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.CompletePrivacyDeletion(ctx, request.ID, worker, processAt); err == nil {
		t.Fatal("CompletePrivacyDeletion succeeded with an aborting account trigger")
	}
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id = ?`, request.ID).Scan(&outboxRows); err != nil || outboxRows != 0 {
		t.Fatalf("outbox rows after rolled-back deletion = %d, %v", outboxRows, err)
	}
	if _, err := s.UserByID(ctx, account.ID); err != nil {
		t.Fatalf("account after rolled-back deletion = %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `DROP TRIGGER privacy_delete_outbox_atomic_abort`); err != nil {
		t.Fatal(err)
	}
	if err := s.CompletePrivacyDeletion(ctx, request.ID, worker, processAt); err != nil {
		t.Fatalf("CompletePrivacyDeletion: %v", err)
	}
	var status string
	if err := s.DB().QueryRowContext(ctx, `SELECT status FROM privacy_requests WHERE id = ?`, request.ID).Scan(&status); err != nil || status != "processing" {
		t.Fatalf("request status after transaction = %q, %v", status, err)
	}
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id = ? AND status = 'queued'`, request.ID).Scan(&outboxRows); err != nil || outboxRows != 1 {
		t.Fatalf("pending cleanup outbox rows = %d, %v", outboxRows, err)
	}
	if _, err := serverDB.ExecContext(ctx, `CREATE TRIGGER privacy_agent_cleanup_fail BEFORE DELETE ON agents
		WHEN OLD.id = 'user-agent-1' BEGIN SELECT RAISE(ABORT, 'injected cleanup failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, processed, err := s.ProcessPrivacyCleanup(ctx, worker, processAt); err == nil || !processed {
		t.Fatalf("failed ProcessPrivacyCleanup = %t, %v", processed, err)
	}
	if _, err := serverDB.ExecContext(ctx, `DROP TRIGGER privacy_agent_cleanup_fail`); err != nil {
		t.Fatal(err)
	}
	completed, processed, err := s.ProcessPrivacyCleanup(ctx, worker, processAt.Add(3*time.Minute))
	if err != nil || !processed || completed.Status != "completed" {
		t.Fatalf("retry ProcessPrivacyCleanup = %+v, %t, %v", completed, processed, err)
	}
	var remainingAgents, remainingMetrics int
	if err := serverDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE id = 'user-agent-1'`).Scan(&remainingAgents); err != nil || remainingAgents != 0 {
		t.Fatalf("remaining agent count = %d, %v", remainingAgents, err)
	}
	if err := serverDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_metrics WHERE agent_id = 'user-agent-1'`).Scan(&remainingMetrics); err != nil || remainingMetrics != 0 {
		t.Fatalf("remaining agent metrics count = %d, %v", remainingMetrics, err)
	}
	var retainedOwnerIDs int
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_cleanup_outbox WHERE request_id = ? AND owner_id <> ''`, request.ID).Scan(&retainedOwnerIDs); err != nil || retainedOwnerIDs != 0 {
		t.Fatalf("outbox owner identifiers retained after completion = %d, %v", retainedOwnerIDs, err)
	}
	completed, processed, err = s.ProcessPrivacyCleanup(ctx, worker, processAt.Add(4*time.Minute))
	if err != nil || processed || completed.Status != "" {
		t.Fatalf("idempotent ProcessPrivacyCleanup = %+v, %t, %v", completed, processed, err)
	}
}

func TestPostgresPrivacyDeletionWithLiveServer(t *testing.T) {
	dsn := os.Getenv("REDXT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("REDXT_TEST_POSTGRES_URL is not set")
	}
	db, err := database.Open(config.Database{Type: database.DriverPostgres, URL: dsn}, t.TempDir(), database.UsersDBFile, "users")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := database.EnsureUsersSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	s := New(db)
	account := makeUser(t, s, "postgres-privacy", "postgres-privacy@example.invalid")
	if _, err := s.PrivacyExport(ctx, account.ID); err != nil {
		t.Fatalf("PrivacyExport: %v", err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if _, err := s.CreateReauthProof(ctx, account.ID, "postgres-privacy-session", now); err != nil {
		t.Fatal(err)
	}
	request, created, err := s.CreatePrivacyRequest(ctx, account.ID, "postgres-privacy-session", "delete", strings.Repeat("a", 64), now)
	if err != nil || !created {
		t.Fatalf("CreatePrivacyRequest = %+v, %t, %v", request, created, err)
	}
	worker := "postgres-privacy-worker"
	claimed, err := s.ClaimPrivacyDeletion(ctx, worker, now.Add(24*time.Hour))
	if err != nil || claimed.ID != request.ID {
		t.Fatalf("ClaimPrivacyDeletion = %+v, %v", claimed, err)
	}
	if err := s.CompletePrivacyDeletion(ctx, request.ID, worker, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("CompletePrivacyDeletion: %v", err)
	}
	if _, err := s.UserByID(ctx, account.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account lookup = %v", err)
	}
}
