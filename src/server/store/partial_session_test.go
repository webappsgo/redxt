package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestPartialSessionIsHashedSingleUseAndAccountScoped(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	token, err := s.CreatePartialSession(ctx, "user", 7, "192.0.2.5", "test-agent", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreatePartialSession: %v", err)
	}
	var storedHash string
	if err := s.db.QueryRowContext(ctx, `SELECT token_hash FROM partial_sessions`).Scan(&storedHash); err != nil {
		t.Fatalf("read stored hash: %v", err)
	}
	if storedHash != security.HashToken(token) || storedHash == token {
		t.Fatalf("stored token hash = %q, want SHA-256 of challenge token", storedHash)
	}
	partial, err := s.PendingPartialSession(ctx, token)
	if err != nil {
		t.Fatalf("PendingPartialSession: %v", err)
	}
	if partial.AccountType != "user" || partial.AccountID != 7 || partial.IP != "192.0.2.5" || partial.UserAgent != "test-agent" {
		t.Fatalf("partial session = %+v", partial)
	}
	if _, err := s.ConsumePartialSession(ctx, token, "admin", 7); !errors.Is(err, ErrNotFound) {
		t.Fatalf("consume for another account type = %v, want ErrNotFound", err)
	}
	if _, err := s.ConsumePartialSession(ctx, token, "user", 7); err != nil {
		t.Fatalf("ConsumePartialSession: %v", err)
	}
	if _, err := s.ConsumePartialSession(ctx, token, "user", 7); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second consume = %v, want ErrNotFound", err)
	}
}

func TestExpiredPartialSessionCannotBeUsed(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	token, err := s.CreatePartialSession(ctx, "admin", 3, "", "", time.Nanosecond)
	if err != nil {
		t.Fatalf("CreatePartialSession: %v", err)
	}
	time.Sleep(2 * time.Millisecond)
	if _, err := s.PendingPartialSession(ctx, token); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PendingPartialSession on expired token = %v, want ErrNotFound", err)
	}
}

func TestUserPasskeyRecoveryConsumesOneKeyAndThePartialSession(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "passkey-recovery", "passkey-recovery@example.test")
	keys, hashes, err := security.GenerateRecoveryKeys()
	if err != nil {
		t.Fatalf("GenerateRecoveryKeys: %v", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO passkeys (user_id, credential_id, public_key, name, confirmed, recovery_codes)
		 VALUES (?, 'credential', 'public-key', 'Recovery test', 1, '[]')`, account.ID); err != nil {
		t.Fatalf("insert active passkey: %v", err)
	}
	if err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		return insertRecoveryKeysTx(ctx, tx, "user", account.ID, "set-a", hashes, "active", now())
	}); err != nil {
		t.Fatalf("insert recovery key set: %v", err)
	}
	partial, err := s.CreatePartialSession(ctx, "user", account.ID, "192.0.2.9", "test-agent", time.Minute)
	if err != nil {
		t.Fatalf("CreatePartialSession: %v", err)
	}
	claimed, remaining, err := s.ConsumeUserPartialRecovery(ctx, partial, account.ID, keys[0])
	if err != nil {
		t.Fatalf("ConsumeUserPartialRecovery: %v", err)
	}
	if claimed.AccountType != "user" || claimed.AccountID != account.ID || remaining != len(keys)-1 {
		t.Fatalf("claimed session = %+v, remaining = %d", claimed, remaining)
	}
	if _, _, err := s.ConsumeUserPartialRecovery(ctx, partial, account.ID, keys[0]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replay recovery = %v, want ErrNotFound", err)
	}
	var unused int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys
		WHERE user_type = 'user' AND user_id = ? AND state = 'active' AND used_at IS NULL`, account.ID).Scan(&unused); err != nil {
		t.Fatalf("count remaining recovery keys: %v", err)
	}
	if unused != len(keys)-1 {
		t.Fatalf("remaining shared recovery keys = %d, want %d", unused, len(keys)-1)
	}
}
