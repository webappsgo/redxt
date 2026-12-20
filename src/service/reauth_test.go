package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/security"
)

func TestReauthenticateWithoutMFAStoresCredentialBoundProof(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "reauth-password-only")
	binding := "session:1234"
	startedAt := svc.now()
	expires, err := svc.Reauthenticate(context.Background(), account.ID, binding, testPassword, "", "", "")
	completedAt := svc.now()
	if err != nil || expires.Before(startedAt.Add(15*time.Minute)) || expires.After(completedAt.Add(15*time.Minute)) {
		t.Fatalf("Reauthenticate expiry = %s, error = %v", expires, err)
	}
	if consumed, err := svc.store.ConsumeReauthProof(context.Background(), account.ID, "session:another", svc.now()); err != nil || consumed {
		t.Fatalf("proof transferred to another session = %t, error = %v", consumed, err)
	}
	if consumed, err := svc.store.ConsumeReauthProof(context.Background(), account.ID, binding, svc.now()); err != nil || !consumed {
		t.Fatalf("consume bound proof = %t, error = %v", consumed, err)
	}
	if consumed, err := svc.store.ConsumeReauthProof(context.Background(), account.ID, binding, svc.now()); err != nil || consumed {
		t.Fatalf("proof replay = %t, error = %v", consumed, err)
	}
	if _, err := svc.Reauthenticate(context.Background(), account.ID, binding, "wrong-password", "", "", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("invalid password error = %v, want ErrInvalidCredentials", err)
	}
}

func TestReauthenticateConsumesRecoveryKeyWithProofAtomically(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "reauth-recovery-key")
	ctx := context.Background()
	enrollment, err := svc.StartTwoFactor(ctx, account.ID, testPassword)
	if err != nil {
		t.Fatalf("StartTwoFactor: %v", err)
	}
	code, err := security.TOTPCode(enrollment.Secret, svc.now())
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	keys, err := svc.ConfirmTwoFactor(ctx, account.ID, code)
	if err != nil {
		t.Fatalf("ConfirmTwoFactor: %v", err)
	}
	if err := svc.AcknowledgeTwoFactor(ctx, account.ID, keys.AcknowledgementID); err != nil {
		t.Fatalf("AcknowledgeTwoFactor: %v", err)
	}
	binding := "token:fingerprint"
	if _, err := svc.Reauthenticate(ctx, account.ID, binding, testPassword, "", "", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("missing second factor error = %v, want ErrInvalidCredentials", err)
	}
	expires, err := svc.Reauthenticate(ctx, account.ID, binding, testPassword, "recovery_key", keys.RecoveryKeys[0], "")
	if err != nil || !expires.After(svc.now()) {
		t.Fatalf("recovery-key reauthentication expiry = %s, error = %v", expires, err)
	}
	if consumed, err := svc.store.ConsumeReauthProof(ctx, account.ID, binding, svc.now()); err != nil || !consumed {
		t.Fatalf("recovery proof missing = %t, %v", consumed, err)
	}
	if _, err := svc.Reauthenticate(ctx, account.ID, binding, testPassword, "recovery_key", keys.RecoveryKeys[0], ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("replayed recovery key error = %v, want ErrInvalidCredentials", err)
	}
}
