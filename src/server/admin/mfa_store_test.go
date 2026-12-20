package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestAdminTOTPEnrollmentRequiresRecoveryKeyAcknowledgment(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	admin, err := s.CreateAdmin(ctx, Admin{Username: "mfa-admin", PasswordHash: "hash"})
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	if err := s.SavePendingAdminTOTP(ctx, admin.ID, "encrypted-seed", 1, now); err != nil {
		t.Fatalf("SavePendingAdminTOTP: %v", err)
	}
	enrollment, err := s.AdminTOTP(ctx, admin.ID)
	if err != nil {
		t.Fatalf("AdminTOTP: %v", err)
	}
	if enrollment.Confirmed || !enrollment.PendingExpiresAt.Equal(now.Add(adminMFAPendingLifetime)) {
		t.Fatalf("pending enrollment = %+v", enrollment)
	}
	if err := s.AcknowledgeAdminMFA(ctx, admin.ID, "", now.Add(time.Minute)); err == nil {
		t.Fatal("AcknowledgeAdminMFA succeeded before recovery keys were stored")
	}
	ackHash := security.HashToken("admin-totp-acknowledgment")
	if err := s.ConfirmPendingAdminTOTP(ctx, admin.ID, testRecoveryCodeHashes(), ackHash, now.Add(time.Minute)); err != nil {
		t.Fatalf("ConfirmPendingAdminTOTP: %v", err)
	}
	if err := s.ConfirmPendingAdminTOTP(ctx, admin.ID, testRecoveryCodeHashes(), security.HashToken("replay"), now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed TOTP confirmation error = %v, want ErrNotFound", err)
	}
	if err := s.AcknowledgeAdminMFA(ctx, admin.ID, security.HashToken("wrong-acknowledgment"), now.Add(2*time.Minute)); err == nil {
		t.Fatal("mismatched acknowledgment activated TOTP")
	}
	if err := s.AcknowledgeAdminMFA(ctx, admin.ID, ackHash, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("AcknowledgeAdminMFA: %v", err)
	}
	enrollment, err = s.AdminTOTP(ctx, admin.ID)
	if err != nil {
		t.Fatalf("AdminTOTP after acknowledgment: %v", err)
	}
	if !enrollment.Confirmed || !enrollment.PendingExpiresAt.IsZero() {
		t.Fatalf("acknowledged enrollment = %+v", enrollment)
	}
	status, err := s.AdminMFAStatus(ctx, admin.ID)
	if err != nil {
		t.Fatalf("AdminMFAStatus: %v", err)
	}
	if !status.TOTPEnabled || status.PasskeyCount != 0 || status.RecoveryKeysCount != 10 {
		t.Fatalf("AdminMFAStatus = %+v", status)
	}
}

func TestAdminPasskeyChallengeIsOriginBoundAndSingleUse(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	account, err := s.CreateAdmin(ctx, Admin{Username: "passkey-challenge-admin", PasswordHash: "hash"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	challenge := AdminPasskeyChallenge{AdminID: account.ID, ChallengeIDHash: security.HashToken("opaque-id"),
		ChallengeIDEncrypted: "ciphertext", OptionsJSON: `{"publicKey":{"challenge":"challenge"}}`,
		SessionData: `{"challenge":"opaque"}`, Origin: "https://admin.example.test", RPID: "admin.example.test",
		Name: "Laptop", CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	if _, err := s.SaveAdminPasskeyChallenge(ctx, challenge); err != nil {
		t.Fatalf("SaveAdminPasskeyChallenge: %v", err)
	}
	got, err := s.ConsumeAdminPasskeyChallenge(ctx, account.ID, challenge.ChallengeIDHash, now.Add(time.Minute))
	if err != nil || got.Origin != challenge.Origin || got.RPID != challenge.RPID || got.SessionData != challenge.SessionData {
		t.Fatalf("consumed challenge = %+v, error = %v", got, err)
	}
	if _, err := s.ConsumeAdminPasskeyChallenge(ctx, account.ID, challenge.ChallengeIDHash, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed challenge error = %v, want ErrNotFound", err)
	}
}

func TestAdminPasskeyLoginChallengeBindsPartialSessionAndIsSingleUse(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	account, err := s.CreateAdmin(ctx, Admin{Username: "passkey-login-admin", PasswordHash: "hash"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	challenge := AdminPasskeyChallenge{AdminID: account.ID, ChallengeIDHash: security.HashToken("login-challenge"),
		PartialTokenHash: security.HashToken("partial-one"), SessionData: `{"challenge":"opaque"}`,
		Origin: "https://admin.example.test", RPID: "admin.example.test", CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	if err := s.SaveAdminPasskeyLoginChallenge(ctx, challenge); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConsumeAdminPasskeyLoginChallenge(ctx, account.ID, security.HashToken("partial-other"), challenge.ChallengeIDHash, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mismatched partial session error = %v, want ErrNotFound", err)
	}
	got, err := s.ConsumeAdminPasskeyLoginChallenge(ctx, account.ID, challenge.PartialTokenHash, challenge.ChallengeIDHash, now.Add(time.Minute))
	if err != nil || got.Origin != challenge.Origin || got.RPID != challenge.RPID {
		t.Fatalf("consumed login challenge = %+v, error = %v", got, err)
	}
	if _, err := s.ConsumeAdminPasskeyLoginChallenge(ctx, account.ID, challenge.PartialTokenHash, challenge.ChallengeIDHash, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed login challenge error = %v, want ErrNotFound", err)
	}
}

func TestAdminPasskeyReauthenticationChallengeIsSingleUse(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	account, err := s.CreateAdmin(ctx, Admin{Username: "passkey-reauth-admin", PasswordHash: "hash"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	challenge := AdminPasskeyChallenge{AdminID: account.ID, ChallengeIDHash: security.HashToken("reauth-challenge"),
		SessionData: `{"challenge":"opaque"}`, Origin: "https://admin.example.test", RPID: "admin.example.test",
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	if err := s.SaveAdminPasskeyReauthChallenge(ctx, challenge); err != nil {
		t.Fatal(err)
	}
	got, err := s.ConsumeAdminPasskeyReauthChallenge(ctx, account.ID, challenge.ChallengeIDHash, now.Add(time.Minute))
	if err != nil || got.Origin != challenge.Origin || got.RPID != challenge.RPID || got.SessionData != challenge.SessionData {
		t.Fatalf("consumed reauthentication challenge = %+v, error = %v", got, err)
	}
	if _, err := s.ConsumeAdminPasskeyReauthChallenge(ctx, account.ID, challenge.ChallengeIDHash, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed reauthentication challenge error = %v, want ErrNotFound", err)
	}
}

func TestAdminPasskeyActivationRequiresBoundAcknowledgment(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	account, err := s.CreateAdmin(ctx, Admin{Username: "passkey-ack-admin", PasswordHash: "hash"})
	if err != nil {
		t.Fatal(err)
	}
	codes, hashes, err := security.GenerateRecoveryKeys()
	if err != nil || len(codes) != security.RecoveryKeyCount {
		t.Fatalf("GenerateRecoveryKeys returned %d codes: %v", len(codes), err)
	}
	recoveryJSON, err := json.Marshal(hashes)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(recoveryJSON)
	ackHash := security.HashToken("single-use-ack")
	now := time.Now().UTC()
	if err := s.SavePendingAdminPasskey(ctx, AdminPasskey{AdminID: account.ID, CredentialID: "credential-id",
		PublicKey: "public-key", Name: "Laptop"}, ackHash, hex.EncodeToString(digest[:]), hashes, now); err != nil {
		t.Fatalf("SavePendingAdminPasskey: %v", err)
	}
	var recoveryCodes string
	if err := s.db.QueryRowContext(ctx, `SELECT recovery_codes FROM admin_passkeys WHERE admin_id = ? AND confirmed = 0`, account.ID).Scan(&recoveryCodes); err != nil || recoveryCodes != "[]" {
		t.Fatalf("pending passkey legacy recovery_codes = %q, error = %v", recoveryCodes, err)
	}
	if err := s.AcknowledgeAdminPasskey(ctx, account.ID, security.HashToken("wrong-ack"), now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong acknowledgment error = %v, want ErrNotFound", err)
	}
	if status, err := s.AdminMFAStatus(ctx, account.ID); err != nil || status.PasskeyCount != 0 {
		t.Fatalf("wrong acknowledgment activated a passkey: status=%+v error=%v", status, err)
	}
	if err := s.AcknowledgeAdminPasskey(ctx, account.ID, ackHash, now.Add(time.Minute)); err != nil {
		t.Fatalf("AcknowledgeAdminPasskey: %v", err)
	}
	if err := s.AcknowledgeAdminPasskey(ctx, account.ID, ackHash, now.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed acknowledgment error = %v, want ErrNotFound", err)
	}
	status, err := s.AdminMFAStatus(ctx, account.ID)
	if err != nil || status.PasskeyCount != 1 || status.RecoveryKeysCount != security.RecoveryKeyCount {
		t.Fatalf("acknowledged passkey status = %+v, error = %v", status, err)
	}
}

func TestAdminPasskeyManagementUsesOpaqueIDsAndClearsOrphanedRecoveryKeys(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	account, err := s.CreateAdmin(ctx, Admin{Username: "passkey-manage-admin", PasswordHash: "hash"})
	if err != nil {
		t.Fatal(err)
	}
	hashes := testRecoveryCodeHashes()
	encoded, err := json.Marshal(hashes)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(encoded)
	now := time.Now().UTC()
	if err := s.SavePendingAdminPasskey(ctx, AdminPasskey{AdminID: account.ID, CredentialID: "manage-credential", PublicKey: "public", Name: "Old name"},
		security.HashToken("manage-ack"), hex.EncodeToString(digest[:]), hashes, now); err != nil {
		t.Fatal(err)
	}
	if err := s.AcknowledgeAdminPasskey(ctx, account.ID, security.HashToken("manage-ack"), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	keys, err := s.AdminPasskeys(ctx, account.ID)
	if err != nil || len(keys) != 1 || len(keys[0].PublicID) != 36 {
		t.Fatalf("active passkeys = %+v, error = %v", keys, err)
	}
	updated, err := s.RenameAdminPasskey(ctx, account.ID, keys[0].PublicID, "New name")
	if err != nil || updated.ID != keys[0].PublicID || updated.OldName != "Old name" || updated.Name != "New name" {
		t.Fatalf("renamed passkey = %+v, error = %v", updated, err)
	}
	if _, err := s.RenameAdminPasskey(ctx, account.ID+1, keys[0].PublicID, "Foreign"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign rename error = %v, want ErrNotFound", err)
	}
	if err := s.DeleteAdminPasskey(ctx, account.ID, keys[0].PublicID); err != nil {
		t.Fatalf("DeleteAdminPasskey: %v", err)
	}
	if err := s.DeleteAdminPasskey(ctx, account.ID, keys[0].PublicID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed delete error = %v, want ErrNotFound", err)
	}
	status, err := s.AdminMFAStatus(ctx, account.ID)
	if err != nil || status.PasskeyCount != 0 || status.RecoveryKeysCount != 0 {
		t.Fatalf("status after last passkey revoke = %+v, error = %v", status, err)
	}
}

func TestAdminMFAAcknowledgmentRejectsExpiredPendingTOTP(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	admin, err := s.CreateAdmin(ctx, Admin{Username: "expired-mfa-admin", PasswordHash: "hash"})
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	if err := s.SavePendingAdminTOTP(ctx, admin.ID, "encrypted-seed", 1, now); err != nil {
		t.Fatalf("SavePendingAdminTOTP: %v", err)
	}
	ackHash := security.HashToken("expired-admin-totp-acknowledgment")
	if err := s.ConfirmPendingAdminTOTP(ctx, admin.ID, testRecoveryCodeHashes(), ackHash, now.Add(time.Minute)); err != nil {
		t.Fatalf("ConfirmPendingAdminTOTP: %v", err)
	}
	if err := s.AcknowledgeAdminMFA(ctx, admin.ID, ackHash, now.Add(adminMFAPendingLifetime)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired acknowledgment error = %v, want ErrNotFound", err)
	}
	status, err := s.AdminMFAStatus(ctx, admin.ID)
	if err != nil {
		t.Fatalf("AdminMFAStatus: %v", err)
	}
	if status.TOTPEnabled {
		t.Fatal("expired pending TOTP became active")
	}
}

func TestAdminMFAStorageDoesNotReadRegularUserTOTP(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	admin, err := s.CreateAdmin(ctx, Admin{Username: "isolated-admin", PasswordHash: "hash"})
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	_, err = database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)`, "regular", "regular@example.test", "hash")
	if err != nil {
		t.Fatalf("insert Regular User: %v", err)
	}
	if _, err = database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO totp_secrets (user_type, user_id, secret, state) SELECT 'user', id, ?, 'active' FROM users WHERE username = ?`, "enc:v1:user-ciphertext", "regular"); err != nil {
		t.Fatalf("insert Regular User TOTP: %v", err)
	}
	if _, err := s.AdminTOTP(ctx, admin.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("AdminTOTP read a Regular User enrollment: %v", err)
	}
}

func testRecoveryCodeHashes() []string {
	hashes := make([]string, 10)
	for i := range hashes {
		digest := sha256.Sum256([]byte{byte(i + 1)})
		hashes[i] = hex.EncodeToString(digest[:])
	}
	return hashes
}
