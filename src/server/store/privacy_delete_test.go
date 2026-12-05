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
