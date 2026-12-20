package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/store"
)

func TestBeginPasskeyRegistrationBindsOneUseChallenge(t *testing.T) {
	svc := newTestService(t)
	now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	svc.clock = func() time.Time { return now }
	account := newUser(t, svc, "passkey-setup")
	started, err := svc.BeginPasskeyRegistration(context.Background(), account.ID, testPassword, "https://login.example.test")
	if err != nil {
		t.Fatalf("BeginPasskeyRegistration: %v", err)
	}
	if started.ChallengeID == "" || started.Options == nil || started.Options.Response.RelyingParty.ID != "login.example.test" {
		t.Fatalf("registration response missing RP options or challenge ID: %#v", started)
	}
	if started.Options.Response.AuthenticatorSelection.UserVerification != "required" || started.Options.Response.AuthenticatorSelection.ResidentKey != "required" {
		t.Fatalf("authenticator selection = %#v", started.Options.Response.AuthenticatorSelection)
	}
	retry, err := svc.BeginPasskeyRegistration(context.Background(), account.ID, testPassword, "https://login.example.test")
	if err != nil || retry.Options == nil || retry.ChallengeID != started.ChallengeID || retry.Options.Response.Challenge.String() != started.Options.Response.Challenge.String() {
		t.Fatalf("registration retry = %#v, error = %v; want saved challenge", retry, err)
	}
	challenge, err := svc.store.ConsumePasskeyChallenge(context.Background(), account.ID, security.HashToken(started.ChallengeID), svc.now())
	if err != nil {
		t.Fatalf("consume stored challenge: %v", err)
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.Challenge), &session); err != nil {
		t.Fatalf("decode stored WebAuthn session: %v", err)
	}
	if session.Challenge == "" || session.Origin != "https://login.example.test" || session.RelyingPartyID != "login.example.test" {
		t.Fatalf("session is not origin and RP bound: %#v", session)
	}
	if !challenge.ExpiresAt.Equal(svc.now().Add(passkeyChallengeLifetime)) {
		t.Fatalf("challenge expiry = %s, want five minutes", challenge.ExpiresAt)
	}
}

func TestBeginPasskeyRegistrationRejectsBadPasswordAndInsecureOrigin(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "passkey-invalid")
	if _, err := svc.BeginPasskeyRegistration(context.Background(), account.ID, "wrong-password", "https://login.example.test"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("bad password error = %v, want ErrInvalidCredentials", err)
	}
	if _, err := svc.BeginPasskeyRegistration(context.Background(), account.ID, testPassword, "http://login.example.test"); !errors.Is(err, ErrValidation) {
		t.Fatalf("insecure origin error = %v, want ErrValidation", err)
	}
	if _, err := svc.BeginPasskeyRegistration(context.Background(), account.ID, testPassword, "https://attacker.test/path"); !errors.Is(err, ErrValidation) {
		t.Fatalf("origin with path error = %v, want ErrValidation", err)
	}
	if _, err := svc.store.ConsumePasskeyChallenge(context.Background(), account.ID, "any", time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("invalid attempts stored a challenge: %v", err)
	}
}

func TestPasskeyAcknowledgmentActivatesCredentialAndRecoveryKeys(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "passkey-ack")
	hashes := make([]string, 10)
	for i := range hashes {
		hashes[i] = security.HashToken("recovery-key-" + string(rune('a'+i)))
	}
	encoded, err := json.Marshal(hashes)
	if err != nil {
		t.Fatalf("encode recovery hashes: %v", err)
	}
	acknowledgementID := "pending-passkey-ack-id"
	if err := svc.store.SavePendingPasskey(context.Background(), store.Passkey{
		UserID: account.ID, CredentialID: "Y3JlZA", PublicKey: "cHVibGlj", Name: "Laptop",
		Confirmed: false, SetupVerified: true, PendingExpires: svc.now().Add(15 * time.Minute),
		AckHash: security.HashToken(acknowledgementID), RecoveryDigest: security.HashToken(strings.Join(hashes, "\n")),
		RecoveryCodes: string(encoded),
	}); err != nil {
		t.Fatalf("save pending passkey: %v", err)
	}
	if enabled, err := svc.TwoFactorEnabled(context.Background(), account.ID); err != nil || enabled {
		t.Fatalf("pending passkey state = enabled %v, err %v", enabled, err)
	}
	if err := svc.AcknowledgeTwoFactor(context.Background(), account.ID, acknowledgementID); err != nil {
		t.Fatalf("acknowledge pending passkey: %v", err)
	}
	if enabled, err := svc.TwoFactorEnabled(context.Background(), account.ID); err != nil || !enabled {
		t.Fatalf("active passkey state = enabled %v, err %v", enabled, err)
	}
	active, err := svc.store.UserPasskeys(context.Background(), account.ID)
	if err != nil || len(active) != 1 || active[0].RecoveryCodes != "[]" || active[0].AckHash != "" {
		t.Fatalf("active credential and recovery state = %#v, err %v", active, err)
	}
	var activeKeys int
	if err := svc.store.DB().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM recovery_keys
		WHERE user_type = 'user' AND user_id = ? AND set_id = ? AND state = 'active' AND used_at IS NULL`,
		account.ID, security.HashToken(acknowledgementID)).Scan(&activeKeys); err != nil {
		t.Fatalf("count activated recovery keys: %v", err)
	}
	if activeKeys != security.RecoveryKeyCount {
		t.Fatalf("activated recovery keys = %d, want %d", activeKeys, security.RecoveryKeyCount)
	}
	if err := svc.AcknowledgeTwoFactor(context.Background(), account.ID, acknowledgementID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed acknowledgment error = %v, want ErrNotFound", err)
	}
}
