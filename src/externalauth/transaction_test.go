package externalauth

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func openTransactionTestDB(t *testing.T) *database.DB {
	t.Helper()
	db, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := database.EnsureServerSchema(context.Background(), db); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSAMLLogoutTransactionDoesNotRequireOIDCNonce(t *testing.T) {
	ctx := context.Background()
	db := openTransactionTestDB(t)
	if err := SaveTransaction(ctx, db, "saml_slo", "example", "relay-state", "", "request-id", 5*time.Minute); err != nil {
		t.Fatalf("save SAML logout transaction: %v", err)
	}
	transaction, err := ConsumeTransaction(ctx, db, "saml_slo", "example", "relay-state")
	if err != nil {
		t.Fatalf("consume SAML logout transaction: %v", err)
	}
	if transaction.Nonce != "" || transaction.CodeVerifier != "request-id" {
		t.Fatalf("SAML logout transaction = %#v", transaction)
	}
	if err := SaveTransaction(ctx, db, "oidc", "example", "state-without-nonce", "", "verifier", 5*time.Minute); err == nil {
		t.Fatal("OIDC transaction without nonce was accepted")
	}
}

func TestAPILoginTransactionPollCompletionAndReplay(t *testing.T) {
	ctx := context.Background()
	db := openTransactionTestDB(t)
	if err := SaveAPITransaction(ctx, db, "example", "state", "nonce", "verifier", "request", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := ConsumeTransaction(ctx, db, "oidc", "example", "state"); err == nil {
		t.Fatal("browser transaction kind mismatch succeeded")
	}
	if _, err := ConsumeTransaction(ctx, db, "oidc_api", "example", "state"); err == nil {
		t.Fatal("mismatched state use did not invalidate transaction")
	}
	if err := SaveAPITransaction(ctx, db, "example", "fresh-state", "nonce", "verifier", "fresh-request", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	transaction, err := ConsumeTransaction(ctx, db, "oidc_api", "example", "fresh-state")
	if err != nil || transaction.StateHash == "" {
		t.Fatalf("consume native state = %#v, %v", transaction, err)
	}
	if _, pending, err := PollAPITransaction(ctx, db, "example", "fresh-request", ""); err != nil || !pending {
		t.Fatalf("pending poll = %v, %v", pending, err)
	}
	if _, err := ConsumeTransaction(ctx, db, "oidc_api", "example", "fresh-state"); err == nil {
		t.Fatal("replayed browser state succeeded")
	}
	if _, _, err := PollAPITransaction(ctx, db, "example", "fresh-request", ""); err == nil {
		t.Fatal("state replay did not invalidate the native transaction")
	}
	if _, _, err := PollAPITransaction(ctx, db, "example", "fresh-request", "early-code"); err == nil {
		t.Fatal("a transaction invalidated by state replay remained pollable")
	}
	if err := SaveAPITransaction(ctx, db, "example", "retry-state", "nonce", "verifier", "retry-request", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	transaction, err = ConsumeTransaction(ctx, db, "oidc_api", "example", "retry-state")
	if err != nil {
		t.Fatal(err)
	}
	if err := CompleteAPITransaction(ctx, db, transaction.StateHash, "code", `{"token":"session"}`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PollAPITransaction(ctx, db, "example", "retry-request", "wrong-code"); err == nil {
		t.Fatal("mismatched code succeeded")
	}
	if _, _, err := PollAPITransaction(ctx, db, "example", "retry-request", ""); err == nil {
		t.Fatal("mismatched code did not invalidate the transaction")
	}
	if err := SaveAPITransaction(ctx, db, "example", "success-state", "nonce", "verifier", "success-request", 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	transaction, err = ConsumeTransaction(ctx, db, "oidc_api", "example", "success-state")
	if err != nil {
		t.Fatal(err)
	}
	if err := CompleteAPITransaction(ctx, db, transaction.StateHash, "success-code", `{"token":"session"}`); err != nil {
		t.Fatal(err)
	}
	result, pending, err := PollAPITransaction(ctx, db, "example", "success-request", "success-code")
	if err != nil || pending || result != `{"token":"session"}` {
		t.Fatalf("completed poll = %q, pending %v, error %v", result, pending, err)
	}
	if _, _, err := PollAPITransaction(ctx, db, "example", "success-request", ""); err == nil {
		t.Fatal("completed transaction replay succeeded")
	}
}

func TestAPILoginTransactionExpiryAndSingleUse(t *testing.T) {
	ctx := context.Background()
	db := openTransactionTestDB(t)
	if err := SaveAPITransaction(ctx, db, "example", "state", "nonce", "verifier", "request", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := CompleteAPITransaction(ctx, db, "missing-state", "code", `{}`); err == nil {
		t.Fatal("missing transaction completed")
	}
	if _, _, err := PollAPITransaction(ctx, db, "other-provider", "request", ""); err == nil {
		t.Fatal("provider mismatch succeeded")
	}
	if _, _, err := PollAPITransaction(ctx, db, "example", "request", ""); err == nil {
		t.Fatal("provider mismatch did not invalidate transaction")
	}
	if err := SaveAPITransaction(ctx, db, "example", "expired-state", "nonce", "verifier", "expired-request", time.Minute); err != nil {
		t.Fatal(err)
	}
	_, err := database.ExecContext(ctx, db, database.TimeoutWrite, `UPDATE external_auth_transactions SET expires_at = ? WHERE state_hash = ?`, database.FormatTime(time.Now().UTC().Add(-time.Second)), security.HashToken("expired-state"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := PollAPITransaction(ctx, db, "example", "expired-request", ""); err == nil {
		t.Fatal("expired transaction succeeded")
	}
	if err := SaveAPITransaction(ctx, db, "example", "failed-state", "nonce", "verifier", "failed-request", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := FailAPITransaction(ctx, db, security.HashToken("failed-state")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PollAPITransaction(ctx, db, "example", "failed-request", ""); err == nil {
		t.Fatal("failed browser callback remained pollable")
	}
}

func TestRecordSAMLAssertionRejectsReplayAndScopesIDsByProvider(t *testing.T) {
	ctx := context.Background()
	db := openTransactionTestDB(t)
	expiresAt := time.Now().UTC().Add(time.Minute)
	if err := RecordSAMLAssertion(ctx, db, "corp", "assertion-1", expiresAt); err != nil {
		t.Fatalf("first assertion reservation failed: %v", err)
	}
	if err := RecordSAMLAssertion(ctx, db, "corp", "assertion-1", expiresAt); err == nil {
		t.Fatal("replayed assertion ID was accepted")
	}
	if err := RecordSAMLAssertion(ctx, db, "other", "assertion-1", expiresAt); err != nil {
		t.Fatalf("same assertion ID from another provider was rejected: %v", err)
	}
}
