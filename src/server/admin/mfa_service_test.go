package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/security"
	serverstore "github.com/webappsgo/redxt/src/server/store"
)

func TestAdminPrimaryPasskeyLoginUsesDiscoverableOneUseChallenge(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	started, err := svc.BeginAdminPrimaryPasskeyLogin(ctx, "https://admin.example.test")
	if err != nil {
		t.Fatalf("BeginAdminPrimaryPasskeyLogin: %v", err)
	}
	if started.Options == nil || started.ChallengeID == "" || len(started.Options.Response.AllowedCredentials) != 0 || started.Options.Response.Challenge.String() == "" {
		t.Fatalf("discoverable passkey options = %+v", started)
	}
	challenge, err := svc.store.ConsumeAdminPrimaryPasskeyChallenge(ctx, security.HashToken(started.ChallengeID), time.Now().UTC())
	if err != nil {
		t.Fatalf("consume primary challenge: %v", err)
	}
	if challenge.Origin != "https://admin.example.test" || challenge.RPID != "admin.example.test" || challenge.SessionData == "" {
		t.Fatalf("stored primary challenge = %+v", challenge)
	}
	if _, err := svc.store.ConsumeAdminPrimaryPasskeyChallenge(ctx, security.HashToken(started.ChallengeID), time.Now().UTC()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed primary challenge = %v, want ErrNotFound", err)
	}
}

func TestAdminPrimaryPasskeyLoginConsumesMalformedAssertion(t *testing.T) {
	ctx := context.Background()
	svc, _ := newTestService(t)
	started, err := svc.BeginAdminPrimaryPasskeyLogin(ctx, "https://admin.example.test")
	if err != nil {
		t.Fatalf("BeginAdminPrimaryPasskeyLogin: %v", err)
	}
	if _, _, err := svc.CompleteAdminPrimaryPasskeyLogin(ctx, started.ChallengeID, []byte("not-json"), false, "192.0.2.1", "test-agent"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("malformed assertion error = %v, want ErrInvalidCredentials", err)
	}
	if _, err := svc.store.ConsumeAdminPrimaryPasskeyChallenge(ctx, security.HashToken(started.ChallengeID), time.Now().UTC()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("malformed assertion left a reusable challenge: %v", err)
	}
}

func TestAdminPrimaryPasskeyLoginAcceptsSignedDiscoverableAssertion(t *testing.T) {
	for _, api := range []bool{false, true} {
		name := "browser session"
		if api {
			name = "API token"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			svc, serverDB := newTestService(t)
			setupToken := seedSetupToken(t, serverDB)
			account, err := svc.CompleteSetup(ctx, setupToken, "passkey-primary", "passkey-primary@example.test", "correct horse battery staple")
			if err != nil {
				t.Fatalf("CompleteSetup: %v", err)
			}
			privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("generate authenticator key: %v", err)
			}
			credentialID := make([]byte, 32)
			if _, err := rand.Read(credentialID); err != nil {
				t.Fatalf("generate credential ID: %v", err)
			}
			publicKey := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
			publicKey = append(publicKey, privateKey.X.FillBytes(make([]byte, 32))...)
			publicKey = append(publicKey, 0x22, 0x58, 0x20)
			publicKey = append(publicKey, privateKey.Y.FillBytes(make([]byte, 32))...)
			if _, err := svc.store.db.ExecContext(ctx, `INSERT INTO admin_passkeys
				(public_id, admin_id, credential_id, public_key, sign_count, name, transports, confirmed, created_at)
				VALUES (?, ?, ?, ?, 0, 'test passkey', '[]', 1, ?)`, "primary-"+strconv.FormatInt(account.ID, 10),
				account.ID, base64.RawURLEncoding.EncodeToString(credentialID), base64.RawURLEncoding.EncodeToString(publicKey),
				time.Now().UTC()); err != nil {
				t.Fatalf("store confirmed test passkey: %v", err)
			}
			origin := "https://admin.example.test"
			started, err := svc.BeginAdminPrimaryPasskeyLogin(ctx, origin)
			if err != nil {
				t.Fatalf("BeginAdminPrimaryPasskeyLogin: %v", err)
			}
			var storedSession string
			if err := svc.store.db.QueryRowContext(ctx, `SELECT session_data FROM admin_primary_passkey_challenges WHERE challenge_id_hash = ?`,
				security.HashToken(started.ChallengeID)).Scan(&storedSession); err != nil {
				t.Fatalf("load assertion session: %v", err)
			}
			var session struct {
				Challenge string `json:"challenge"`
			}
			if err := json.Unmarshal([]byte(storedSession), &session); err != nil || session.Challenge == "" {
				t.Fatalf("decode assertion session challenge: %+v, error %v", session, err)
			}
			credentialJSON := signedDiscoverableAssertion(t, privateKey, credentialID,
				[]byte(strconv.FormatInt(account.ID, 10)), session.Challenge, origin, "admin.example.test", 1)
			resolvedID, err := svc.store.AdminIDByConfirmedPasskey(ctx, base64.RawURLEncoding.EncodeToString(credentialID))
			if err != nil || resolvedID != account.ID {
				t.Fatalf("resolve stored credential owner = %d, error %v; want %d", resolvedID, err, account.ID)
			}
			token, authenticated, err := svc.CompleteAdminPrimaryPasskeyLogin(ctx, started.ChallengeID, credentialJSON, api, "192.0.2.40", "test-authenticator")
			if err != nil || token == "" || authenticated.ID != account.ID {
				t.Fatalf("CompleteAdminPrimaryPasskeyLogin = account %d, token present %t, error %v", authenticated.ID, token != "", err)
			}
			if api {
				if !strings.HasPrefix(token, "adm_") {
					t.Fatalf("API login token prefix = %q, want adm_", token[:min(len(token), 8)])
				}
			} else {
				session, err := svc.store.SessionByHash(ctx, security.HashToken(token))
				if err != nil || !session.TwoFactorOK {
					t.Fatalf("passkey browser session = %+v, error %v; want MFA satisfied", session, err)
				}
			}
			var count uint32
			if err := svc.store.db.QueryRowContext(ctx, `SELECT sign_count FROM admin_passkeys WHERE admin_id = ?`, account.ID).Scan(&count); err != nil || count != 1 {
				t.Fatalf("authenticator counter = %d, error %v; want 1", count, err)
			}
		})
	}
}

func signedDiscoverableAssertion(t *testing.T, privateKey *ecdsa.PrivateKey, credentialID, userHandle []byte, challenge, origin, rpID string, counter uint32) []byte {
	t.Helper()
	authenticatorData := make([]byte, 37)
	rpIDHash := sha256.Sum256([]byte(rpID))
	copy(authenticatorData, rpIDHash[:])
	authenticatorData[32] = 0x05
	binary.BigEndian.PutUint32(authenticatorData[33:], counter)
	clientData, err := json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{Type: "webauthn.get", Challenge: challenge, Origin: origin})
	if err != nil {
		t.Fatalf("marshal client data: %v", err)
	}
	clientDataHash := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authenticatorData...), clientDataHash[:]...)
	signedHash := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, signedHash[:])
	if err != nil {
		t.Fatalf("sign authenticator assertion: %v", err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	assertion, err := json.Marshal(map[string]any{
		"id": encode(credentialID), "rawId": encode(credentialID), "type": "public-key",
		"response": map[string]string{
			"authenticatorData": encode(authenticatorData), "clientDataJSON": encode(clientData),
			"signature": encode(signature), "userHandle": encode(userHandle),
		},
	})
	if err != nil {
		t.Fatalf("marshal authenticator assertion: %v", err)
	}
	return assertion
}

func TestAdminTOTPSetupAndRecoveryLifecycle(t *testing.T) {
	ctx := context.Background()
	svc, serverDB := newTestService(t)
	setupToken := seedSetupToken(t, serverDB)
	account, err := svc.CompleteSetup(ctx, setupToken, "mfa-owner", "mfa-owner@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("GenerateEncryptionKey: %v", err)
	}
	cipher, err := security.NewCipher(key, 1)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	svc.SetSecurityCipher(cipher)

	if _, err := svc.StartAdminTOTP(ctx, account.ID, "wrong password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("StartAdminTOTP with wrong password = %v, want ErrInvalidCredentials", err)
	}
	setup, err := svc.StartAdminTOTP(ctx, account.ID, "correct horse battery staple")
	if err != nil {
		t.Fatalf("StartAdminTOTP: %v", err)
	}
	if setup.Secret == "" || !strings.HasPrefix(setup.URI, "otpauth://totp/") {
		t.Fatalf("TOTP setup response = %+v", setup)
	}
	stored, err := svc.store.AdminTOTP(ctx, account.ID)
	if err != nil || stored.SecretEncrypted == setup.Secret || stored.KeyVersion != 1 || stored.Confirmed || stored.SetupVerified {
		t.Fatalf("pending TOTP storage = %+v, error = %v", stored, err)
	}
	retry, err := svc.StartAdminTOTP(ctx, account.ID, "correct horse battery staple")
	if err != nil || retry != setup {
		t.Fatalf("repeated StartAdminTOTP = %+v, error = %v; want original setup %+v", retry, err, setup)
	}
	storedRetry, err := svc.store.AdminTOTP(ctx, account.ID)
	if err != nil || storedRetry.SecretEncrypted != stored.SecretEncrypted || !storedRetry.CreatedAt.Equal(stored.CreatedAt) {
		t.Fatalf("repeated setup replaced its saved enrollment: before=%+v after=%+v error=%v", stored, storedRetry, err)
	}

	code, err := security.TOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	result, err := svc.ConfirmAdminTOTP(ctx, account.ID, code)
	if err != nil {
		t.Fatalf("ConfirmAdminTOTP: %v", err)
	}
	if len(result.RecoveryKeys) != security.RecoveryKeyCount || result.AcknowledgementID == "" {
		t.Fatalf("recovery-key result = %+v", result)
	}
	var storedAck, credentialKind, credentialID, setID string
	if err := svc.store.db.QueryRowContext(ctx, `SELECT id_hash, credential_kind, credential_id, set_id
		FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ?`, account.ID).Scan(
		&storedAck, &credentialKind, &credentialID, &setID); err != nil {
		t.Fatalf("read recovery acknowledgment: %v", err)
	}
	if storedAck != security.HashToken(result.AcknowledgementID) || credentialKind != "totp" ||
		credentialID != strconv.FormatInt(account.ID, 10) || setID != storedAck {
		t.Fatalf("stored recovery acknowledgment = %q/%q/%q/%q", storedAck, credentialKind, credentialID, setID)
	}
	var pendingKeys int
	if err := svc.store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys
		WHERE user_type = 'admin' AND user_id = ? AND set_id = ? AND state = 'pending_ack'`, account.ID, setID).Scan(&pendingKeys); err != nil || pendingKeys != security.RecoveryKeyCount {
		t.Fatalf("pending shared recovery keys = %d, error = %v", pendingKeys, err)
	}
	if _, err := svc.ConfirmAdminTOTP(ctx, account.ID, code); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("replayed TOTP confirmation = %v, want ErrInvalidCredentials", err)
	}
	if err := svc.AcknowledgeAdminRecoveryKeys(ctx, account.ID, result.AcknowledgementID); err != nil {
		t.Fatalf("AcknowledgeAdminRecoveryKeys: %v", err)
	}
	if err := svc.AcknowledgeAdminRecoveryKeys(ctx, account.ID, result.AcknowledgementID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed recovery acknowledgment = %v, want ErrNotFound", err)
	}
	status, err := svc.AdminMFA(ctx, account.ID)
	if err != nil || !status.TOTPEnabled || status.RecoveryKeysCount != security.RecoveryKeyCount {
		t.Fatalf("active MFA status = %+v, error = %v", status, err)
	}

	code, err = security.TOTPCode(setup.Secret, time.Now())
	if err != nil || svc.VerifyAdminSecondFactor(ctx, account.ID, code) != nil {
		t.Fatalf("active TOTP verification failed: %v", err)
	}
	if err := svc.VerifyAdminSecondFactor(ctx, account.ID, strings.ToUpper(result.RecoveryKeys[0])); err != nil {
		t.Fatalf("case-insensitive recovery verification: %v", err)
	}
	if err := svc.VerifyAdminSecondFactor(ctx, account.ID, result.RecoveryKeys[0]); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("reused recovery key = %v, want ErrInvalidCredentials", err)
	}

	code, err = security.TOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("TOTPCode before regeneration: %v", err)
	}
	replacement, err := svc.RegenerateAdminRecoveryKeys(ctx, account.ID, code)
	if err != nil || len(replacement) != security.RecoveryKeyCount {
		t.Fatalf("RegenerateAdminRecoveryKeys = %d keys, error = %v", len(replacement), err)
	}
	if err := svc.VerifyAdminSecondFactor(ctx, account.ID, result.RecoveryKeys[1]); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old recovery key after regeneration = %v, want ErrInvalidCredentials", err)
	}

	code, err = security.TOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("TOTPCode before disable: %v", err)
	}
	if err := svc.DisableAdminTOTP(ctx, account.ID, code); err != nil {
		t.Fatalf("DisableAdminTOTP: %v", err)
	}
	status, err = svc.AdminMFA(ctx, account.ID)
	if err != nil || status.TOTPEnabled || status.RecoveryKeysCount != 0 {
		t.Fatalf("MFA status after disable = %+v, error = %v", status, err)
	}
	replacement, err = svc.RegenerateAdminRecoveryKeys(ctx, account.ID, "")
	if err != nil || len(replacement) != security.RecoveryKeyCount {
		t.Fatalf("password-only recovery-key regeneration without a second factor = %d keys, error = %v", len(replacement), err)
	}
}

func TestAdminPasskeyRegistrationStartsWithTrustedOneUseChallenge(t *testing.T) {
	ctx := context.Background()
	svc, serverDB := newTestService(t)
	setupToken := seedSetupToken(t, serverDB)
	account, err := svc.CompleteSetup(ctx, setupToken, "passkey-owner", "passkey-owner@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher(key, 1)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSecurityCipher(cipher)
	if _, err := svc.BeginAdminPasskeyRegistration(ctx, account.ID, "wrong password", "Laptop", "https://admin.example.test", "redxt"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password start error = %v, want ErrInvalidCredentials", err)
	}
	started, err := svc.BeginAdminPasskeyRegistration(ctx, account.ID, "correct horse battery staple", "Laptop", "https://admin.example.test", "redxt")
	if err != nil {
		t.Fatalf("BeginAdminPasskeyRegistration: %v", err)
	}
	if started.ChallengeID == "" || started.Options == nil || started.Options.Response.Challenge.String() == "" || started.Options.Response.RelyingParty.ID != "admin.example.test" {
		t.Fatalf("registration options are missing their challenge or RP binding: %+v", started)
	}
	retry, err := svc.BeginAdminPasskeyRegistration(ctx, account.ID, "correct horse battery staple", "Laptop", "https://admin.example.test", "redxt")
	if err != nil || retry.Options == nil || retry.ChallengeID != started.ChallengeID || retry.Options.Response.Challenge.String() != started.Options.Response.Challenge.String() {
		t.Fatalf("registration retry = %+v, error = %v; want the saved challenge", retry, err)
	}
	challenge, err := svc.store.ConsumeAdminPasskeyChallenge(ctx, account.ID, security.HashToken(started.ChallengeID), time.Now().UTC())
	if err != nil || challenge.Origin != "https://admin.example.test" || challenge.RPID != "admin.example.test" {
		t.Fatalf("stored challenge = %+v, error = %v", challenge, err)
	}
	if _, err := svc.store.ConsumeAdminPasskeyChallenge(ctx, account.ID, security.HashToken(started.ChallengeID), time.Now().UTC()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed challenge error = %v, want ErrNotFound", err)
	}
}

func TestAdminPartialPasskeyLoginCreatesBoundAssertionChallenge(t *testing.T) {
	ctx := context.Background()
	svc, serverDB := newTestService(t)
	setupToken := seedSetupToken(t, serverDB)
	account, err := svc.CompleteSetup(ctx, setupToken, "passkey-login", "passkey-login@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	hashes := testRecoveryCodeHashes()
	encoded, err := json.Marshal(hashes)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(encoded)
	if err := svc.store.SavePendingAdminPasskey(ctx, AdminPasskey{AdminID: account.ID,
		CredentialID: "Y3JlZGVudGlhbA", PublicKey: "AQID", Name: "Test key"},
		security.HashToken("ack"), hex.EncodeToString(digest[:]), hashes, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.AcknowledgeAdminPasskey(ctx, account.ID, security.HashToken("ack"), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	partial, err := serverstore.New(svc.store.db).CreatePartialSession(ctx, "admin", account.ID, "192.0.2.1", "test-agent", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	started, err := svc.BeginAdminPartialPasskeyLogin(ctx, partial, "https://admin.example.test")
	if err != nil {
		t.Fatalf("BeginAdminPartialPasskeyLogin: %v", err)
	}
	if started.ChallengeID == "" || started.Options == nil || started.Options.Response.Challenge.String() == "" || len(started.Options.Response.AllowedCredentials) != 1 {
		t.Fatalf("assertion options = %+v", started)
	}
	stored, err := svc.store.ConsumeAdminPasskeyLoginChallenge(ctx, account.ID, security.HashToken(partial), security.HashToken(started.ChallengeID), time.Now().UTC())
	if err != nil || stored.Origin != "https://admin.example.test" || stored.RPID != "admin.example.test" {
		t.Fatalf("stored assertion challenge = %+v, error = %v", stored, err)
	}
}

func TestAdminTwoFactorLoginConsumesPartialSessionForWebAndAPI(t *testing.T) {
	ctx := context.Background()
	svc, serverDB := newTestService(t)
	setupToken := seedSetupToken(t, serverDB)
	account, err := svc.CompleteSetup(ctx, setupToken, "mfa-login", "mfa-login@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("GenerateEncryptionKey: %v", err)
	}
	cipher, err := security.NewCipher(key, 1)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	svc.SetSecurityCipher(cipher)
	setup, err := svc.StartAdminTOTP(ctx, account.ID, "correct horse battery staple")
	if err != nil {
		t.Fatalf("StartAdminTOTP: %v", err)
	}
	code, err := security.TOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	recoveryResult, err := svc.ConfirmAdminTOTP(ctx, account.ID, code)
	if err != nil {
		t.Fatalf("ConfirmAdminTOTP: %v", err)
	}
	if err := svc.AcknowledgeAdminRecoveryKeys(ctx, account.ID, recoveryResult.AcknowledgementID); err != nil {
		t.Fatalf("AcknowledgeAdminRecoveryKeys: %v", err)
	}

	userStore := serverstore.New(svc.store.db)
	webPartial, webAccount, err := svc.Login(ctx, account.Username, "correct horse battery staple", "192.0.2.10", "web-agent")
	if err != nil || webPartial == "" || webAccount.ID != account.ID {
		t.Fatalf("admin password login challenge = %t, account %d, error %v", webPartial != "", webAccount.ID, err)
	}
	pending, err := userStore.PendingPartialSession(ctx, webPartial)
	if err != nil || pending.AccountType != "admin" || pending.AccountID != account.ID || time.Until(pending.ExpiresAt) > 5*time.Minute {
		t.Fatalf("admin password login did not create the configured partial challenge: %+v, %v", pending, err)
	}
	code, _ = security.TOTPCode(setup.Secret, time.Now())
	webSession, completedWebAccount, err := svc.CompleteLoginTwoFactor(ctx, webPartial, code)
	if err != nil || webSession == "" || completedWebAccount.ID != account.ID {
		t.Fatalf("CompleteLoginTwoFactor = session %t, account %d, error %v", webSession != "", completedWebAccount.ID, err)
	}
	if _, err := svc.CurrentAdmin(ctx, webSession); err != nil {
		t.Fatalf("web MFA session is not valid: %v", err)
	}
	if _, _, err := svc.CompleteLoginTwoFactor(ctx, webPartial, code); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("reused web partial session = %v, want ErrInvalidCredentials", err)
	}

	apiPartial, apiLoginAccount, requires2FA, err := svc.LoginAPI(ctx, account.Username, "correct horse battery staple", "192.0.2.11", "api-agent")
	if err != nil || !requires2FA || apiLoginAccount.ID != account.ID {
		t.Fatalf("admin API password login challenge = %t, account %d, error %v", requires2FA, apiLoginAccount.ID, err)
	}
	code, _ = security.TOTPCode(setup.Secret, time.Now())
	apiToken, apiAccount, err := svc.CompleteLoginAPITwoFactor(ctx, apiPartial, code)
	if err != nil || apiAccount.ID != account.ID || !strings.HasPrefix(apiToken, security.PrefixAdmin) {
		t.Fatalf("CompleteLoginAPITwoFactor = %q, account %d, error %v", security.TokenPrefixDisplay(apiToken), apiAccount.ID, err)
	}
	storedToken, err := userStore.TokenByHash(ctx, security.HashToken(apiToken))
	if err != nil || storedToken.Name != "login" || storedToken.Scope != string(security.ScopeGlobal) || time.Until(storedToken.ExpiresAt) > 24*time.Hour || time.Until(storedToken.ExpiresAt) < 23*time.Hour {
		t.Fatalf("API login token = %+v, error = %v", storedToken, err)
	}
	if _, err := userStore.PendingPartialSession(ctx, apiPartial); !errors.Is(err, serverstore.ErrNotFound) {
		t.Fatalf("API partial session after completion = %v, want ErrNotFound", err)
	}
	recoveryPartial, err := userStore.CreatePartialSession(ctx, "admin", account.ID, "192.0.2.12", "recovery-agent", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreatePartialSession(recovery): %v", err)
	}
	recoveryToken, recoveredAccount, remaining, err := svc.CompleteLoginAPIRecovery(ctx, recoveryPartial, recoveryResult.RecoveryKeys[0])
	if err != nil || recoveredAccount.ID != account.ID || remaining != security.RecoveryKeyCount-1 || !strings.HasPrefix(recoveryToken, security.PrefixAdmin) {
		t.Fatalf("CompleteLoginAPIRecovery = %q, account %d, remaining %d, error %v", security.TokenPrefixDisplay(recoveryToken), recoveredAccount.ID, remaining, err)
	}
}
