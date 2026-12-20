package service

import (
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/security"
)

func TestTwoFactorEnrollmentRequiresPasswordVerificationAndRecoveryAcknowledgment(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "mfa-user")
	now := time.Now().UTC().Truncate(time.Second)
	svc.clock = func() time.Time { return now }
	ctx := context.Background()

	if _, err := svc.StartTwoFactor(ctx, account.ID, "wrong password"); err != ErrInvalidCredentials {
		t.Fatalf("StartTwoFactor with wrong password: err = %v, want ErrInvalidCredentials", err)
	}
	if _, err := svc.store.TOTPForUser(ctx, account.ID); err == nil {
		t.Fatal("wrong password created a TOTP enrollment")
	}

	enrollment, err := svc.StartTwoFactor(ctx, account.ID, testPassword)
	if err != nil {
		t.Fatalf("StartTwoFactor: %v", err)
	}
	retry, err := svc.StartTwoFactor(ctx, account.ID, testPassword)
	if err != nil {
		t.Fatalf("StartTwoFactor retry: %v", err)
	}
	if retry.Secret != enrollment.Secret || retry.URI != enrollment.URI {
		t.Fatal("TOTP setup retry returned a different pending enrollment")
	}
	stored, err := svc.store.TOTPForUser(ctx, account.ID)
	if err != nil {
		t.Fatalf("TOTPForUser: %v", err)
	}
	if stored.Confirmed || stored.SetupVerified || !stored.PendingExpiresAt.Equal(now.Add(15*time.Minute)) || stored.RecoveryCodes != "[]" {
		t.Fatalf("initial enrollment state = %+v", stored)
	}

	code, err := security.TOTPCode(enrollment.Secret, now)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	confirmation, err := svc.ConfirmTwoFactor(ctx, account.ID, code)
	if err != nil {
		t.Fatalf("ConfirmTwoFactor: %v", err)
	}
	if len(confirmation.RecoveryKeys) != 10 || confirmation.AcknowledgementID == "" {
		t.Fatalf("ConfirmTwoFactor returned %d recovery keys and acknowledgement ID %q, want 10 keys and an ID", len(confirmation.RecoveryKeys), confirmation.AcknowledgementID)
	}
	pattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}$`)
	for _, key := range confirmation.RecoveryKeys {
		if !pattern.MatchString(key) {
			t.Errorf("recovery key %q does not use the required format", key)
		}
	}
	enabled, err := svc.TwoFactorEnabled(ctx, account.ID)
	if err != nil {
		t.Fatalf("TwoFactorEnabled before acknowledgment: %v", err)
	}
	if enabled {
		t.Fatal("TOTP became active before recovery-key acknowledgment")
	}
	if err := svc.AcknowledgeTwoFactor(ctx, account.ID, "not-the-issued-acknowledgment-id"); err != ErrNotFound {
		t.Fatalf("wrong acknowledgment ID: err = %v, want ErrNotFound", err)
	}
	if err := svc.AcknowledgeTwoFactor(ctx, account.ID, confirmation.AcknowledgementID); err != nil {
		t.Fatalf("AcknowledgeTwoFactor: %v", err)
	}
	if err := svc.AcknowledgeTwoFactor(ctx, account.ID, confirmation.AcknowledgementID); err != ErrNotFound {
		t.Fatalf("replayed AcknowledgeTwoFactor: err = %v, want ErrNotFound", err)
	}
	enabled, err = svc.TwoFactorEnabled(ctx, account.ID)
	if err != nil {
		t.Fatalf("TwoFactorEnabled after acknowledgment: %v", err)
	}
	if !enabled {
		t.Fatal("TOTP was not activated after recovery-key acknowledgment")
	}
}

func TestTwoFactorEnrollmentExpiresBeforeAcknowledgment(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "expired-mfa-user")
	now := time.Now().UTC().Truncate(time.Second)
	svc.clock = func() time.Time { return now }
	ctx := context.Background()
	enrollment, err := svc.StartTwoFactor(ctx, account.ID, testPassword)
	if err != nil {
		t.Fatalf("StartTwoFactor: %v", err)
	}
	code, err := security.TOTPCode(enrollment.Secret, now)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	confirmation, err := svc.ConfirmTwoFactor(ctx, account.ID, code)
	if err != nil {
		t.Fatalf("ConfirmTwoFactor: %v", err)
	}
	now = now.Add(15 * time.Minute)
	if err := svc.AcknowledgeTwoFactor(ctx, account.ID, confirmation.AcknowledgementID); err != ErrNotFound {
		t.Fatalf("AcknowledgeTwoFactor after expiry: err = %v, want ErrNotFound", err)
	}
	enabled, err := svc.TwoFactorEnabled(ctx, account.ID)
	if err != nil {
		t.Fatalf("TwoFactorEnabled after expiry: %v", err)
	}
	if enabled {
		t.Fatal("expired pending enrollment became active")
	}
}

func TestTwoFactorTransitionEmailsIncludeRequestIP(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "mfa-notification-ip")
	now := time.Now().UTC().Truncate(time.Second)
	svc.clock = func() time.Time { return now }
	var receivedIPs []string
	svc.userNotificationEmail = func(_ context.Context, _, _ string, vars map[string]string) error {
		receivedIPs = append(receivedIPs, vars["ip"])
		return nil
	}

	enrollment, err := svc.StartTwoFactor(context.Background(), account.ID, testPassword)
	if err != nil {
		t.Fatalf("StartTwoFactor: %v", err)
	}
	code, err := security.TOTPCode(enrollment.Secret, now)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	confirmation, err := svc.ConfirmTwoFactor(context.Background(), account.ID, code)
	if err != nil {
		t.Fatalf("ConfirmTwoFactor: %v", err)
	}
	if err := svc.AcknowledgeTwoFactorFromIP(context.Background(), account.ID, confirmation.AcknowledgementID, "198.51.100.26"); err != nil {
		t.Fatalf("AcknowledgeTwoFactorFromIP: %v", err)
	}
	if err := svc.DisableTwoFactorFromIP(context.Background(), account.ID, testPassword, "203.0.113.8"); err != nil {
		t.Fatalf("DisableTwoFactorFromIP: %v", err)
	}
	if len(receivedIPs) != 2 || receivedIPs[0] != "198.51.100.26" || receivedIPs[1] != "203.0.113.8" {
		t.Fatalf("2FA transition email IPs = %#v", receivedIPs)
	}
}

func TestRecoveryKeyIsConsumedOnceAcrossAccountSessions(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "shared-recovery-key")
	now := time.Now().UTC().Truncate(time.Second)
	svc.clock = func() time.Time { return now }
	ctx := context.Background()
	enrollment, err := svc.StartTwoFactor(ctx, account.ID, testPassword)
	if err != nil {
		t.Fatalf("StartTwoFactor: %v", err)
	}
	code, err := security.TOTPCode(enrollment.Secret, now)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	confirmation, err := svc.ConfirmTwoFactor(ctx, account.ID, code)
	if err != nil {
		t.Fatalf("ConfirmTwoFactor: %v", err)
	}
	if err := svc.AcknowledgeTwoFactor(ctx, account.ID, confirmation.AcknowledgementID); err != nil {
		t.Fatalf("AcknowledgeTwoFactor: %v", err)
	}
	token, err := svc.store.CreatePartialSession(ctx, "user", account.ID, "192.0.2.4", "test-agent", time.Minute)
	if err != nil {
		t.Fatalf("CreatePartialSession: %v", err)
	}
	claimed, claimedAccount, remaining, err := svc.CompletePartialRecovery(ctx, token, confirmation.RecoveryKeys[0])
	if err != nil || claimed.AccountID != account.ID || claimedAccount.ID != account.ID || remaining != security.RecoveryKeyCount-1 {
		t.Fatalf("CompletePartialRecovery = %+v, %+v, %d, %v", claimed, claimedAccount, remaining, err)
	}
	token, err = svc.store.CreatePartialSession(ctx, "user", account.ID, "192.0.2.4", "test-agent", time.Minute)
	if err != nil {
		t.Fatalf("CreatePartialSession for replay: %v", err)
	}
	if _, _, _, err := svc.CompletePartialRecovery(ctx, token, confirmation.RecoveryKeys[0]); err != ErrInvalidCredentials {
		t.Fatalf("replayed recovery key error = %v, want ErrInvalidCredentials", err)
	}
	var used, unused int
	if err := svc.store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys
		WHERE user_type = 'user' AND user_id = ? AND state = 'active' AND used_at IS NOT NULL`, account.ID).Scan(&used); err != nil {
		t.Fatalf("count used recovery keys: %v", err)
	}
	if err := svc.store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys
		WHERE user_type = 'user' AND user_id = ? AND state = 'active' AND used_at IS NULL`, account.ID).Scan(&unused); err != nil {
		t.Fatalf("count unused recovery keys: %v", err)
	}
	if used != 1 || unused != security.RecoveryKeyCount-1 {
		t.Fatalf("recovery-key state = %d used, %d unused; want 1 used and %d unused", used, unused, security.RecoveryKeyCount-1)
	}
}

func TestRegenerateRecoveryKeysRequiresBothFactorsAndInvalidatesOldSet(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "recovery-rotation")
	now := time.Now().UTC().Truncate(time.Second)
	svc.clock = func() time.Time { return now }
	ctx := context.Background()
	enrollment, err := svc.StartTwoFactor(ctx, account.ID, testPassword)
	if err != nil {
		t.Fatalf("StartTwoFactor: %v", err)
	}
	code, err := security.TOTPCode(enrollment.Secret, now)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	confirmation, err := svc.ConfirmTwoFactor(ctx, account.ID, code)
	if err != nil {
		t.Fatalf("ConfirmTwoFactor: %v", err)
	}
	if err := svc.AcknowledgeTwoFactor(ctx, account.ID, confirmation.AcknowledgementID); err != nil {
		t.Fatalf("AcknowledgeTwoFactor: %v", err)
	}

	for _, attempt := range []struct {
		password string
		code     string
	}{
		{password: "wrong password", code: code},
		{password: testPassword, code: "000000"},
	} {
		if _, err := svc.RegenerateRecoveryKeys(ctx, account.ID, attempt.password, attempt.code); err != ErrInvalidCredentials {
			t.Fatalf("RegenerateRecoveryKeys(%q, %q): err = %v, want ErrInvalidCredentials", attempt.password, attempt.code, err)
		}
	}

	newKeys, err := svc.RegenerateRecoveryKeys(ctx, account.ID, testPassword, code)
	if err != nil {
		t.Fatalf("RegenerateRecoveryKeys: %v", err)
	}
	if len(newKeys) != security.RecoveryKeyCount {
		t.Fatalf("generated %d keys, want %d", len(newKeys), security.RecoveryKeyCount)
	}
	stored, err := svc.store.TOTPForUser(ctx, account.ID)
	if err != nil {
		t.Fatalf("TOTPForUser: %v", err)
	}
	if stored.RecoveryCodes != "[]" {
		t.Fatalf("TOTP row contains recovery-key material: %q", stored.RecoveryCodes)
	}
	var activeCount int
	if err := svc.store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys
		WHERE user_type = 'user' AND user_id = ? AND state = 'active' AND used_at IS NULL`, account.ID).Scan(&activeCount); err != nil {
		t.Fatalf("count active recovery keys: %v", err)
	}
	if activeCount != len(newKeys) {
		t.Fatalf("stored %d active recovery keys, want %d", activeCount, len(newKeys))
	}
	for _, oldKey := range confirmation.RecoveryKeys {
		hash, valid := security.HashRecoveryKey(oldKey)
		if !valid {
			t.Fatalf("generated old key %q has invalid format", oldKey)
		}
		var count int
		if err := svc.store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys
			WHERE user_type = 'user' AND user_id = ? AND key_hash = ? AND state = 'active' AND used_at IS NULL`, account.ID, hash).Scan(&count); err != nil {
			t.Fatalf("check old recovery key: %v", err)
		}
		if count != 0 {
			t.Fatalf("old recovery key %q remains active", oldKey)
		}
	}
	for _, newKey := range newKeys {
		hash, valid := security.HashRecoveryKey(newKey)
		if !valid {
			t.Fatalf("generated new key %q has invalid format", newKey)
		}
		var count int
		if err := svc.store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys
			WHERE user_type = 'user' AND user_id = ? AND key_hash = ? AND state = 'active' AND used_at IS NULL`, account.ID, hash).Scan(&count); err != nil {
			t.Fatalf("check new recovery key: %v", err)
		}
		if count != 1 {
			t.Errorf("new key %q active rows = %d, want 1", newKey, count)
		}
	}
}
