package admin

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	serverstore "github.com/webappsgo/redxt/src/server/store"
)

// AdminTOTPSetup is shown once while a Server Admin configures TOTP.
type AdminTOTPSetup struct {
	Secret string
	URI    string
}

type AdminTOTPRecoveryResult struct {
	RecoveryKeys      []string `json:"recovery_keys"`
	AcknowledgementID string   `json:"acknowledgement_id"`
}

// AdminPasskeyRegistrationStart is safe to return to the WebAuthn client.
type AdminPasskeyRegistrationStart struct {
	Options     *protocol.CredentialCreation `json:"options"`
	ChallengeID string                       `json:"challenge_id"`
}

// AdminPasskeyLoginStart contains assertion options for a pending admin login.
type AdminPasskeyLoginStart struct {
	Options     *protocol.CredentialAssertion `json:"options"`
	ChallengeID string                        `json:"challenge_id"`
}

// AdminPasskeyRegistrationResult contains recovery material shown once after
// a validated credential has been stored as pending acknowledgment.
type AdminPasskeyRegistrationResult struct {
	RecoveryKeys      []string `json:"recovery_keys"`
	AcknowledgementID string   `json:"acknowledgement_id"`
}

type adminWebAuthnUser struct {
	account     Admin
	credentials []webauthn.Credential
}

func (u adminWebAuthnUser) WebAuthnID() []byte                         { return []byte(strconv.FormatInt(u.account.ID, 10)) }
func (u adminWebAuthnUser) WebAuthnName() string                       { return u.account.Username }
func (u adminWebAuthnUser) WebAuthnDisplayName() string                { return u.account.Username }
func (u adminWebAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// BeginAdminPasskeyRegistration verifies the current password and creates a
// five-minute origin-bound WebAuthn registration challenge.
func (s *Service) BeginAdminPasskeyRegistration(ctx context.Context, adminID int64, password, name, origin, displayName string) (AdminPasskeyRegistrationStart, error) {
	if s == nil || s.store == nil || strings.TrimSpace(password) == "" {
		return AdminPasskeyRegistrationStart{}, ErrInvalidCredentials
	}
	if s.mfaCipher == nil {
		return AdminPasskeyRegistrationStart{}, errors.New("admin: MFA encryption is unavailable")
	}
	name = strings.TrimSpace(name)
	if len([]rune(name)) < 1 || len([]rune(name)) > 64 {
		return AdminPasskeyRegistrationStart{}, ErrInvalidCredentials
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return AdminPasskeyRegistrationStart{}, ErrInvalidCredentials
		}
	}
	account, err := s.store.AdminByID(ctx, adminID)
	if err != nil || account.Disabled {
		return AdminPasskeyRegistrationStart{}, ErrInvalidCredentials
	}
	valid, err := security.VerifyPassword(password, account.PasswordHash)
	if err != nil || !valid {
		return AdminPasskeyRegistrationStart{}, ErrInvalidCredentials
	}
	originURL, rpID, err := validateAdminPasskeyOrigin(origin)
	if err != nil {
		return AdminPasskeyRegistrationStart{}, err
	}
	keys, err := s.store.AdminPasskeys(ctx, adminID)
	if err != nil {
		return AdminPasskeyRegistrationStart{}, err
	}
	credentials := make([]webauthn.Credential, 0, len(keys))
	exclusions := make([]protocol.CredentialDescriptor, 0, len(keys))
	for _, key := range keys {
		id, err := base64.RawURLEncoding.DecodeString(key.CredentialID)
		if err != nil {
			return AdminPasskeyRegistrationStart{}, errors.New("admin: stored passkey ID is invalid")
		}
		publicKey, err := base64.RawURLEncoding.DecodeString(key.PublicKey)
		if err != nil {
			return AdminPasskeyRegistrationStart{}, errors.New("admin: stored passkey public key is invalid")
		}
		transports := make([]protocol.AuthenticatorTransport, 0, len(key.Transports))
		for _, transport := range key.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(transport))
		}
		credentials = append(credentials, webauthn.Credential{ID: id, PublicKey: publicKey, Transport: transports,
			Authenticator: webauthn.Authenticator{SignCount: key.SignCount}})
		exclusions = append(exclusions, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType,
			CredentialID: protocol.URLEncodedBase64(id), Transport: transports})
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = "redxt"
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID: rpID, RPDisplayName: displayName, RPOrigins: []string{originURL},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute},
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute},
		},
	})
	if err != nil {
		return AdminPasskeyRegistrationStart{}, err
	}
	options, session, err := wa.BeginRegistration(adminWebAuthnUser{account: account, credentials: credentials},
		webauthn.WithExclusions(exclusions), webauthn.WithRegistrationOrigin(originURL))
	if err != nil {
		return AdminPasskeyRegistrationStart{}, fmt.Errorf("admin: begin passkey registration: %w", err)
	}
	challengeID, err := security.RandomString(48)
	if err != nil {
		return AdminPasskeyRegistrationStart{}, err
	}
	sessionData, err := json.Marshal(session)
	if err != nil {
		return AdminPasskeyRegistrationStart{}, err
	}
	optionsData, err := json.Marshal(options)
	if err != nil {
		return AdminPasskeyRegistrationStart{}, err
	}
	encryptedChallengeID, err := s.mfaCipher.EncryptString(challengeID)
	if err != nil {
		return AdminPasskeyRegistrationStart{}, err
	}
	now := time.Now().UTC()
	saved, err := s.store.SaveAdminPasskeyChallenge(ctx, AdminPasskeyChallenge{
		AdminID: adminID, ChallengeIDHash: security.HashToken(challengeID), ChallengeIDEncrypted: encryptedChallengeID,
		OptionsJSON: string(optionsData), SessionData: string(sessionData), Origin: originURL, RPID: rpID,
		Name: name, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	})
	if err != nil {
		return AdminPasskeyRegistrationStart{}, err
	}
	if saved.ChallengeIDHash == security.HashToken(challengeID) {
		return AdminPasskeyRegistrationStart{Options: options, ChallengeID: challengeID}, nil
	}
	savedChallengeID, err := s.mfaCipher.DecryptString(saved.ChallengeIDEncrypted)
	if err != nil || security.HashToken(savedChallengeID) != saved.ChallengeIDHash {
		return AdminPasskeyRegistrationStart{}, errors.New("admin: stored passkey challenge ID is invalid")
	}
	var savedOptions protocol.CredentialCreation
	if err := json.Unmarshal([]byte(saved.OptionsJSON), &savedOptions); err != nil {
		return AdminPasskeyRegistrationStart{}, fmt.Errorf("admin: decode saved passkey options: %w", err)
	}
	return AdminPasskeyRegistrationStart{Options: &savedOptions, ChallengeID: savedChallengeID}, nil
}

// CompleteAdminPasskeyRegistration consumes the challenge, validates the
// attestation and returns recovery keys once with a one-use acknowledgment ID.
func (s *Service) CompleteAdminPasskeyRegistration(ctx context.Context, adminID int64, challengeID string, credentialJSON []byte) (AdminPasskeyRegistrationResult, error) {
	if s == nil || s.store == nil || adminID < 1 || challengeID == "" || len(credentialJSON) == 0 {
		return AdminPasskeyRegistrationResult{}, ErrInvalidCredentials
	}
	challenge, err := s.store.ConsumeAdminPasskeyChallenge(ctx, adminID, security.HashToken(challengeID), time.Now().UTC())
	if err != nil {
		return AdminPasskeyRegistrationResult{}, ErrInvalidCredentials
	}
	account, err := s.store.AdminByID(ctx, adminID)
	if err != nil || account.Disabled {
		return AdminPasskeyRegistrationResult{}, ErrInvalidCredentials
	}
	keys, err := s.store.AdminPasskeys(ctx, adminID)
	if err != nil {
		return AdminPasskeyRegistrationResult{}, err
	}
	credentials := make([]webauthn.Credential, 0, len(keys))
	for _, key := range keys {
		id, decodeErr := base64.RawURLEncoding.DecodeString(key.CredentialID)
		publicKey, keyErr := base64.RawURLEncoding.DecodeString(key.PublicKey)
		if decodeErr != nil || keyErr != nil {
			return AdminPasskeyRegistrationResult{}, errors.New("admin: stored passkey credential is invalid")
		}
		credentials = append(credentials, webauthn.Credential{ID: id, PublicKey: publicKey,
			Authenticator: webauthn.Authenticator{SignCount: key.SignCount}})
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.SessionData), &session); err != nil {
		return AdminPasskeyRegistrationResult{}, errors.New("admin: stored passkey ceremony is invalid")
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: challenge.RPID, RPDisplayName: "redxt", RPOrigins: []string{challenge.Origin},
		AttestationPreference:  protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired},
		Timeouts:               webauthn.TimeoutsConfig{Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute}},
	})
	if err != nil {
		return AdminPasskeyRegistrationResult{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credentialJSON)
	if err != nil {
		return AdminPasskeyRegistrationResult{}, ErrInvalidCredentials
	}
	credential, err := wa.CreateCredential(adminWebAuthnUser{account: account, credentials: credentials}, session, parsed)
	if err != nil || credential == nil || len(credential.ID) == 0 || len(credential.PublicKey) == 0 || !credential.Flags.UserVerified {
		return AdminPasskeyRegistrationResult{}, ErrInvalidCredentials
	}
	codes, hashes, err := security.GenerateRecoveryKeys()
	if err != nil {
		return AdminPasskeyRegistrationResult{}, err
	}
	recoveryJSON, err := json.Marshal(hashes)
	if err != nil {
		return AdminPasskeyRegistrationResult{}, err
	}
	digest := sha256.Sum256(recoveryJSON)
	ackID, err := security.RandomString(48)
	if err != nil {
		return AdminPasskeyRegistrationResult{}, err
	}
	transports := make([]string, 0, len(credential.Transport))
	for _, transport := range credential.Transport {
		transports = append(transports, string(transport))
	}
	if err := s.store.SavePendingAdminPasskey(ctx, AdminPasskey{
		AdminID: adminID, CredentialID: base64.RawURLEncoding.EncodeToString(credential.ID),
		PublicKey: base64.RawURLEncoding.EncodeToString(credential.PublicKey), SignCount: credential.Authenticator.SignCount,
		Name: challenge.Name, Transports: transports,
	}, security.HashToken(ackID), hex.EncodeToString(digest[:]), hashes, time.Now().UTC()); err != nil {
		return AdminPasskeyRegistrationResult{}, err
	}
	return AdminPasskeyRegistrationResult{RecoveryKeys: codes, AcknowledgementID: ackID}, nil
}

// AcknowledgeAdminPasskey activates the credential only after the owner
// confirms saving its one-time recovery keys.
func (s *Service) AcknowledgeAdminPasskey(ctx context.Context, adminID int64, acknowledgementID string) error {
	if acknowledgementID == "" {
		return ErrNotFound
	}
	wasEnabled, _ := s.TwoFactorEnabled(ctx, adminID)
	if err := s.store.AcknowledgeAdminPasskey(ctx, adminID, security.HashToken(acknowledgementID), time.Now().UTC()); err != nil {
		return err
	}
	if !wasEnabled {
		s.notifyAdminTwoFactorChanged(ctx, adminID, true)
	}
	return nil
}

// RenameAdminPasskey validates and renames one of the admin's active passkeys.
func (s *Service) RenameAdminPasskey(ctx context.Context, adminID int64, publicID, name string) (AdminPasskeyView, error) {
	name = strings.TrimSpace(name)
	runes := []rune(name)
	if adminID < 1 || len(runes) < 1 || len(runes) > 64 || publicID == "" {
		return AdminPasskeyView{}, ErrInvalidPasskeyName
	}
	for _, r := range runes {
		if unicode.IsControl(r) {
			return AdminPasskeyView{}, ErrInvalidPasskeyName
		}
	}
	return s.store.RenameAdminPasskey(ctx, adminID, publicID, name)
}

// RevokeAdminPasskey removes one of the admin's active passkeys.
func (s *Service) RevokeAdminPasskey(ctx context.Context, adminID int64, publicID string) error {
	if adminID < 1 || publicID == "" {
		return ErrNotFound
	}
	wasEnabled, _ := s.TwoFactorEnabled(ctx, adminID)
	if err := s.store.DeleteAdminPasskey(ctx, adminID, publicID); err != nil {
		return err
	}
	stillEnabled, _ := s.TwoFactorEnabled(ctx, adminID)
	if wasEnabled && !stillEnabled {
		s.notifyAdminTwoFactorChanged(ctx, adminID, false)
	}
	return nil
}

// BeginAdminPartialPasskeyLogin starts an assertion ceremony for a password-
// verified admin login and binds it to the expected browser origin and RP ID.
func (s *Service) BeginAdminPartialPasskeyLogin(ctx context.Context, partialToken, origin string) (AdminPasskeyLoginStart, error) {
	if s == nil || s.store == nil || partialToken == "" {
		return AdminPasskeyLoginStart{}, ErrInvalidCredentials
	}
	partial, err := serverstore.New(s.store.db).PendingPartialSession(ctx, partialToken)
	if err != nil || partial.AccountType != "admin" {
		return AdminPasskeyLoginStart{}, ErrInvalidCredentials
	}
	account, err := s.store.AdminByID(ctx, partial.AccountID)
	if err != nil || account.Disabled || (!middleware.IsAllowlisted(ctx) && (account.PermanentlyLocked || account.LockedUntil.After(time.Now().UTC()))) {
		return AdminPasskeyLoginStart{}, ErrInvalidCredentials
	}
	keys, err := s.store.AdminPasskeys(ctx, account.ID)
	if err != nil || len(keys) == 0 {
		return AdminPasskeyLoginStart{}, ErrInvalidCredentials
	}
	credentials := make([]webauthn.Credential, 0, len(keys))
	for _, key := range keys {
		id, idErr := base64.RawURLEncoding.DecodeString(key.CredentialID)
		publicKey, keyErr := base64.RawURLEncoding.DecodeString(key.PublicKey)
		if idErr != nil || keyErr != nil {
			return AdminPasskeyLoginStart{}, errors.New("admin: stored passkey credential is invalid")
		}
		transports := make([]protocol.AuthenticatorTransport, 0, len(key.Transports))
		for _, transport := range key.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(transport))
		}
		credentials = append(credentials, webauthn.Credential{ID: id, PublicKey: publicKey, Transport: transports,
			Authenticator: webauthn.Authenticator{SignCount: key.SignCount}})
	}
	originURL, rpID, err := validateAdminPasskeyOrigin(origin)
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: "redxt", RPOrigins: []string{originURL},
		AttestationPreference:  protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
		Timeouts:               webauthn.TimeoutsConfig{Login: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute}},
	})
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	options, session, err := wa.BeginLogin(adminWebAuthnUser{account: account, credentials: credentials},
		webauthn.WithLoginOrigin(originURL), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	challengeID, err := security.RandomString(48)
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	now := time.Now().UTC()
	if err := s.store.SaveAdminPasskeyLoginChallenge(ctx, AdminPasskeyChallenge{AdminID: account.ID,
		ChallengeIDHash: security.HashToken(challengeID), PartialTokenHash: security.HashToken(partialToken),
		SessionData: string(encoded), Origin: originURL, RPID: rpID, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}); err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	return AdminPasskeyLoginStart{Options: options, ChallengeID: challengeID}, nil
}

// BeginAdminPrimaryPasskeyLogin starts an anonymous discoverable assertion.
func (s *Service) BeginAdminPrimaryPasskeyLogin(ctx context.Context, origin string) (AdminPasskeyLoginStart, error) {
	if s == nil || s.store == nil {
		return AdminPasskeyLoginStart{}, ErrInvalidCredentials
	}
	originURL, rpID, err := validateAdminPasskeyOrigin(origin)
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: "redxt", RPOrigins: []string{originURL},
		AttestationPreference:  protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
		Timeouts:               webauthn.TimeoutsConfig{Login: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute}},
	})
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	options, session, err := wa.BeginDiscoverableLogin(webauthn.WithLoginOrigin(originURL), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	challengeID, err := security.RandomString(48)
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	now := time.Now().UTC()
	if err := s.store.SaveAdminPrimaryPasskeyChallenge(ctx, AdminPasskeyChallenge{
		ChallengeIDHash: security.HashToken(challengeID), SessionData: string(encoded), Origin: originURL,
		RPID: rpID, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}); err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	return AdminPasskeyLoginStart{Options: options, ChallengeID: challengeID}, nil
}

// CompleteAdminPrimaryPasskeyLogin validates a discoverable assertion and
// issues a normal admin web session or API login token.
func (s *Service) CompleteAdminPrimaryPasskeyLogin(ctx context.Context, challengeID string, assertionJSON []byte, api bool, ip, agent string) (string, Admin, error) {
	if s == nil || s.store == nil || challengeID == "" || len(assertionJSON) == 0 {
		return "", Admin{}, ErrInvalidCredentials
	}
	challenge, err := s.store.ConsumeAdminPrimaryPasskeyChallenge(ctx, security.HashToken(challengeID), time.Now().UTC())
	if err != nil {
		return "", Admin{}, ErrInvalidCredentials
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.SessionData), &session); err != nil || len(session.UserID) != 0 {
		return "", Admin{}, ErrInvalidCredentials
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: challenge.RPID, RPDisplayName: "redxt", RPOrigins: []string{challenge.Origin},
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts:              webauthn.TimeoutsConfig{Login: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute}},
	})
	if err != nil {
		return "", Admin{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionJSON)
	if err != nil {
		return "", Admin{}, ErrInvalidCredentials
	}
	var resolved Admin
	credential, err := wa.ValidateDiscoverableLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		adminID, lookupErr := s.store.AdminIDByConfirmedPasskey(ctx, base64.RawURLEncoding.EncodeToString(rawID))
		if lookupErr != nil || string(userHandle) != strconv.FormatInt(adminID, 10) {
			return nil, ErrInvalidCredentials
		}
		account, accountErr := s.store.AdminByID(ctx, adminID)
		if accountErr != nil || account.Disabled || (!middleware.IsAllowlisted(ctx) && (account.PermanentlyLocked || account.LockedUntil.After(time.Now().UTC()))) {
			return nil, ErrInvalidCredentials
		}
		keys, keyErr := s.store.AdminPasskeys(ctx, adminID)
		if keyErr != nil {
			return nil, keyErr
		}
		credentials := make([]webauthn.Credential, 0, len(keys))
		for _, key := range keys {
			id, idErr := base64.RawURLEncoding.DecodeString(key.CredentialID)
			publicKey, keyErr := base64.RawURLEncoding.DecodeString(key.PublicKey)
			if idErr != nil || keyErr != nil {
				return nil, ErrInvalidCredentials
			}
			transports := make([]protocol.AuthenticatorTransport, 0, len(key.Transports))
			for _, transport := range key.Transports {
				transports = append(transports, protocol.AuthenticatorTransport(transport))
			}
			credentials = append(credentials, webauthn.Credential{ID: id, PublicKey: publicKey, Transport: transports,
				Authenticator: webauthn.Authenticator{SignCount: key.SignCount}})
		}
		resolved = account
		return adminWebAuthnUser{account: account, credentials: credentials}, nil
	}, session, parsed)
	if err != nil || credential == nil || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() || resolved.ID < 1 {
		if resolved.ID > 0 {
			if failureErr := s.recordAdminFactorFailure(ctx, resolved.ID); failureErr != nil {
				return "", Admin{}, failureErr
			}
		}
		return "", Admin{}, ErrInvalidCredentials
	}
	keys, err := s.store.AdminPasskeys(ctx, resolved.ID)
	if err != nil {
		return "", Admin{}, err
	}
	matched := false
	for _, key := range keys {
		id, decodeErr := base64.RawURLEncoding.DecodeString(key.CredentialID)
		if decodeErr != nil {
			return "", Admin{}, ErrInvalidCredentials
		}
		if string(id) == string(credential.ID) {
			if err := s.store.UpdateAdminPasskeyUsage(ctx, resolved.ID, key.ID, key.SignCount, credential.Authenticator.SignCount, time.Now().UTC()); err != nil {
				return "", Admin{}, err
			}
			matched = true
			break
		}
	}
	if !matched {
		return "", Admin{}, ErrInvalidCredentials
	}
	if err := s.store.RecordLoginSuccess(ctx, resolved.ID); err != nil {
		return "", Admin{}, err
	}
	var token string
	if api {
		token, err = s.issueAdminLoginToken(ctx, resolved.ID)
	} else {
		token, err = s.openSessionWithFactor(ctx, resolved.ID, ip, agent, true)
	}
	if err != nil {
		return "", Admin{}, err
	}
	if api && s.securityEvent != nil {
		s.securityEvent("audit.admin_api_login_token_issued", map[string]any{
			"account_id": security.HashToken("account:admin:" + strconv.FormatInt(resolved.ID, 10))[:12],
		})
	}
	s.notifyAdminLoginIfNew(ctx, resolved.ID, security.HashToken(token), ip, agent)
	return token, resolved, nil
}

// BeginAdminPasskeyReauthentication creates an origin-bound assertion
// challenge for a signed-in admin who is rotating recovery keys.
func (s *Service) BeginAdminPasskeyReauthentication(ctx context.Context, adminID int64, origin string) (AdminPasskeyLoginStart, error) {
	if s == nil || s.store == nil || adminID < 1 {
		return AdminPasskeyLoginStart{}, ErrInvalidCredentials
	}
	account, err := s.store.AdminByID(ctx, adminID)
	if err != nil || account.Disabled {
		return AdminPasskeyLoginStart{}, ErrInvalidCredentials
	}
	keys, err := s.store.AdminPasskeys(ctx, adminID)
	if err != nil || len(keys) == 0 {
		return AdminPasskeyLoginStart{}, ErrInvalidCredentials
	}
	credentials := make([]webauthn.Credential, 0, len(keys))
	for _, key := range keys {
		id, idErr := base64.RawURLEncoding.DecodeString(key.CredentialID)
		publicKey, keyErr := base64.RawURLEncoding.DecodeString(key.PublicKey)
		if idErr != nil || keyErr != nil {
			return AdminPasskeyLoginStart{}, errors.New("admin: stored passkey credential is invalid")
		}
		transports := make([]protocol.AuthenticatorTransport, 0, len(key.Transports))
		for _, transport := range key.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(transport))
		}
		credentials = append(credentials, webauthn.Credential{ID: id, PublicKey: publicKey, Transport: transports,
			Authenticator: webauthn.Authenticator{SignCount: key.SignCount}})
	}
	originURL, rpID, err := validateAdminPasskeyOrigin(origin)
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: rpID, RPDisplayName: "redxt", RPOrigins: []string{originURL},
		AttestationPreference:  protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired},
		Timeouts:               webauthn.TimeoutsConfig{Login: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute}},
	})
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	options, session, err := wa.BeginLogin(adminWebAuthnUser{account: account, credentials: credentials},
		webauthn.WithLoginOrigin(originURL), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	challengeID, err := security.RandomString(48)
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	now := time.Now().UTC()
	if err := s.store.SaveAdminPasskeyReauthChallenge(ctx, AdminPasskeyChallenge{AdminID: adminID,
		ChallengeIDHash: security.HashToken(challengeID), SessionData: string(encoded), Origin: originURL, RPID: rpID,
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}); err != nil {
		return AdminPasskeyLoginStart{}, err
	}
	return AdminPasskeyLoginStart{Options: options, ChallengeID: challengeID}, nil
}

// VerifyAdminPasskeyReauthentication consumes and validates one assertion,
// including user verification and the authenticator counter update.
func (s *Service) VerifyAdminPasskeyReauthentication(ctx context.Context, adminID int64, challengeID string, assertionJSON []byte) error {
	if s == nil || s.store == nil || adminID < 1 || challengeID == "" || len(assertionJSON) == 0 {
		return ErrInvalidCredentials
	}
	now := time.Now().UTC()
	challenge, err := s.store.ConsumeAdminPasskeyReauthChallenge(ctx, adminID, security.HashToken(challengeID), now)
	if err != nil {
		return ErrInvalidCredentials
	}
	account, err := s.store.AdminByID(ctx, adminID)
	if err != nil || account.Disabled {
		return ErrInvalidCredentials
	}
	keys, err := s.store.AdminPasskeys(ctx, adminID)
	if err != nil {
		return err
	}
	credentials := make([]webauthn.Credential, 0, len(keys))
	for _, key := range keys {
		id, idErr := base64.RawURLEncoding.DecodeString(key.CredentialID)
		publicKey, keyErr := base64.RawURLEncoding.DecodeString(key.PublicKey)
		if idErr != nil || keyErr != nil {
			return errors.New("admin: stored passkey credential is invalid")
		}
		transports := make([]protocol.AuthenticatorTransport, 0, len(key.Transports))
		for _, transport := range key.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(transport))
		}
		credentials = append(credentials, webauthn.Credential{ID: id, PublicKey: publicKey, Transport: transports,
			Authenticator: webauthn.Authenticator{SignCount: key.SignCount}})
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.SessionData), &session); err != nil {
		return ErrInvalidCredentials
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: challenge.RPID, RPDisplayName: "redxt", RPOrigins: []string{challenge.Origin},
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts:              webauthn.TimeoutsConfig{Login: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute}},
	})
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionJSON)
	var credential *webauthn.Credential
	if err == nil {
		credential, err = wa.ValidateLogin(adminWebAuthnUser{account: account, credentials: credentials}, session, parsed)
	}
	if err != nil || credential == nil || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return ErrInvalidCredentials
	}
	for _, key := range keys {
		id, decodeErr := base64.RawURLEncoding.DecodeString(key.CredentialID)
		if decodeErr != nil {
			return errors.New("admin: stored passkey ID is invalid")
		}
		if string(id) == string(credential.ID) {
			return s.store.UpdateAdminPasskeyUsage(ctx, adminID, key.ID, key.SignCount, credential.Authenticator.SignCount, now)
		}
	}
	return ErrInvalidCredentials
}

// CompleteAdminPartialPasskeyLogin validates an assertion, consumes the admin
// partial session and creates the requested browser or API credential.
func (s *Service) CompleteAdminPartialPasskeyLogin(ctx context.Context, partialToken, challengeID string, assertionJSON []byte, api bool) (string, Admin, error) {
	if s == nil || s.store == nil || partialToken == "" || challengeID == "" || len(assertionJSON) == 0 {
		return "", Admin{}, ErrInvalidCredentials
	}
	partial, err := serverstore.New(s.store.db).PendingPartialSession(ctx, partialToken)
	if err != nil || partial.AccountType != "admin" {
		return "", Admin{}, ErrInvalidCredentials
	}
	now := time.Now().UTC()
	challenge, err := s.store.ConsumeAdminPasskeyLoginChallenge(ctx, partial.AccountID, security.HashToken(partialToken), security.HashToken(challengeID), now)
	if err != nil {
		return "", Admin{}, ErrInvalidCredentials
	}
	account, err := s.store.AdminByID(ctx, partial.AccountID)
	if err != nil || account.Disabled || (!middleware.IsAllowlisted(ctx) && (account.PermanentlyLocked || account.LockedUntil.After(now))) {
		return "", Admin{}, ErrInvalidCredentials
	}
	keys, err := s.store.AdminPasskeys(ctx, account.ID)
	if err != nil {
		return "", Admin{}, err
	}
	credentials := make([]webauthn.Credential, 0, len(keys))
	for _, key := range keys {
		id, idErr := base64.RawURLEncoding.DecodeString(key.CredentialID)
		publicKey, keyErr := base64.RawURLEncoding.DecodeString(key.PublicKey)
		if idErr != nil || keyErr != nil {
			return "", Admin{}, errors.New("admin: stored passkey credential is invalid")
		}
		credentials = append(credentials, webauthn.Credential{ID: id, PublicKey: publicKey, Authenticator: webauthn.Authenticator{SignCount: key.SignCount}})
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.SessionData), &session); err != nil {
		return "", Admin{}, ErrInvalidCredentials
	}
	wa, err := webauthn.New(&webauthn.Config{RPID: challenge.RPID, RPDisplayName: "redxt", RPOrigins: []string{challenge.Origin},
		AttestationPreference: protocol.PreferNoAttestation,
		Timeouts:              webauthn.TimeoutsConfig{Login: webauthn.TimeoutConfig{Enforce: true, Timeout: 5 * time.Minute}},
	})
	if err != nil {
		return "", Admin{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(assertionJSON)
	var credential *webauthn.Credential
	if err == nil {
		credential, err = wa.ValidateLogin(adminWebAuthnUser{account: account, credentials: credentials}, session, parsed)
	}
	if err != nil || credential == nil || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		if failErr := s.recordAdminFactorFailure(ctx, account.ID); failErr != nil {
			return "", Admin{}, failErr
		}
		return "", Admin{}, ErrInvalidCredentials
	}
	var matched *AdminPasskey
	for i := range keys {
		id, decodeErr := base64.RawURLEncoding.DecodeString(keys[i].CredentialID)
		if decodeErr != nil {
			return "", Admin{}, errors.New("admin: stored passkey ID is invalid")
		}
		if string(id) == string(credential.ID) {
			matched = &keys[i]
			break
		}
	}
	if matched == nil {
		return "", Admin{}, ErrInvalidCredentials
	}
	if err := s.store.UpdateAdminPasskeyUsage(ctx, account.ID, matched.ID, matched.SignCount, credential.Authenticator.SignCount, now); err != nil {
		if errors.Is(err, ErrNotFound) {
			return "", Admin{}, ErrInvalidCredentials
		}
		return "", Admin{}, err
	}
	claimed, err := serverstore.New(s.store.db).ConsumePartialSession(ctx, partialToken, "admin", account.ID)
	if err != nil {
		return "", Admin{}, ErrInvalidCredentials
	}
	if s.securityEvent != nil {
		s.securityEvent("audit.partial_session_token_consumed", map[string]any{"account_type": "admin", "method": "passkey"})
	}
	if api {
		token, issueErr := s.issueAdminLoginToken(ctx, account.ID)
		if issueErr != nil {
			return "", Admin{}, issueErr
		}
		if s.securityEvent != nil {
			s.securityEvent("audit.admin_api_login_token_issued", map[string]any{"account_id": security.HashToken("account:admin:" + strconv.FormatInt(account.ID, 10))[:12]})
		}
		return token, account, nil
	}
	token, err := s.openSessionWithIdentity(ctx, account.ID, claimed.IP, claimed.UserAgent, true, claimed.Source, claimed.IDPSID, claimed.IDPSub)
	if err != nil {
		return "", Admin{}, err
	}
	return token, account, nil
}

func validateAdminPasskeyOrigin(raw string) (string, string, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.Opaque != "" {
		return "", "", ErrInvalidCredentials
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname())
	if host == "" || (scheme != "https" && scheme != "http") || (scheme != "https" && host != "localhost" && !net.ParseIP(host).IsLoopback()) {
		return "", "", ErrInvalidCredentials
	}
	if port := u.Port(); port != "" {
		value, parseErr := strconv.Atoi(port)
		if parseErr != nil || value < 1 || value > 65535 {
			return "", "", ErrInvalidCredentials
		}
	}
	return scheme + "://" + strings.ToLower(u.Host), host, nil
}

// SetSecurityCipher configures encryption for recoverable admin MFA seeds.
func (s *Service) SetSecurityCipher(cipher *security.Cipher) {
	if cipher == nil {
		s.mfaCipher = nil
		return
	}
	s.mfaCipher = security.NewKeyRing(cipher)
}

// SetSecurityKeyRing configures current and grace-period encryption keys for MFA data.
func (s *Service) SetSecurityKeyRing(keys *security.KeyRing) { s.mfaCipher = keys }

// EncryptDeliveryValue keeps a one-use disclosure encrypted while it is pending.
func (s *Service) EncryptDeliveryValue(value string) (string, error) {
	if s == nil || s.mfaCipher == nil {
		return "", security.ErrCipherUnavailable
	}
	return s.mfaCipher.EncryptString(value)
}

// DecryptDeliveryValue opens a one-use disclosure after its owner consumes it.
func (s *Service) DecryptDeliveryValue(value string) (string, error) {
	if s == nil || s.mfaCipher == nil {
		return "", security.ErrCipherUnavailable
	}
	return s.mfaCipher.DecryptString(value)
}

// StartAdminTOTP verifies the current password and persists a fresh encrypted
// seed that expires unless the admin verifies and acknowledges recovery keys.
func (s *Service) StartAdminTOTP(ctx context.Context, adminID int64, password string) (AdminTOTPSetup, error) {
	return s.startAdminTOTP(ctx, adminID, password, false)
}

func (s *Service) startAdminTOTP(ctx context.Context, adminID int64, password string, allowPending bool) (AdminTOTPSetup, error) {
	if s == nil || s.store == nil || s.mfaCipher == nil {
		return AdminTOTPSetup{}, errors.New("admin: MFA encryption is unavailable")
	}
	account, err := s.store.AdminByID(ctx, adminID)
	if err != nil || account.Disabled && !allowPending {
		return AdminTOTPSetup{}, ErrInvalidCredentials
	}
	if !allowPending {
		valid, err := security.VerifyPassword(password, account.PasswordHash)
		if err != nil || !valid {
			return AdminTOTPSetup{}, ErrInvalidCredentials
		}
	}
	status, err := s.store.AdminMFAStatus(ctx, adminID)
	if err != nil {
		return AdminTOTPSetup{}, err
	}
	if status.TOTPEnabled {
		return AdminTOTPSetup{}, ErrConflict
	}
	now := time.Now().UTC()
	if pending, err := s.store.AdminTOTP(ctx, adminID); err == nil {
		if !pending.Confirmed && !pending.SetupVerified && now.Before(pending.PendingExpiresAt) {
			secret, err := s.mfaCipher.DecryptString(pending.SecretEncrypted)
			if err != nil {
				return AdminTOTPSetup{}, err
			}
			return AdminTOTPSetup{Secret: secret, URI: security.TOTPProvisioningURI("redxt", account.Username, secret)}, nil
		}
	} else if !errors.Is(err, ErrNotFound) {
		return AdminTOTPSetup{}, err
	}
	secret, err := security.GenerateTOTPSecret()
	if err != nil {
		return AdminTOTPSetup{}, err
	}
	encrypted, err := s.mfaCipher.EncryptString(secret)
	if err != nil {
		return AdminTOTPSetup{}, err
	}
	if err := s.store.SavePendingAdminTOTP(ctx, adminID, encrypted, s.mfaCipher.Current().Version(), now); err != nil {
		return AdminTOTPSetup{}, err
	}
	pending, err := s.store.AdminTOTP(ctx, adminID)
	if err != nil {
		return AdminTOTPSetup{}, err
	}
	secret, err = s.mfaCipher.DecryptString(pending.SecretEncrypted)
	if err != nil {
		return AdminTOTPSetup{}, err
	}
	return AdminTOTPSetup{
		Secret: secret,
		URI:    security.TOTPProvisioningURI("redxt", account.Username, secret),
	}, nil
}

// ConfirmAdminTOTP proves possession of the pending seed and returns recovery
// keys once. The store transaction prevents a second confirmation from
// replacing or redisplaying those keys.
func (s *Service) ConfirmAdminTOTP(ctx context.Context, adminID int64, code string) (AdminTOTPRecoveryResult, error) {
	enrollment, err := s.store.AdminTOTP(ctx, adminID)
	if err != nil || enrollment.Confirmed || enrollment.SetupVerified || enrollment.PendingExpiresAt.IsZero() || !time.Now().UTC().Before(enrollment.PendingExpiresAt) {
		return AdminTOTPRecoveryResult{}, ErrInvalidCredentials
	}
	secret, err := s.mfaCipher.DecryptString(enrollment.SecretEncrypted)
	if err != nil || !security.VerifyTOTP(secret, code, time.Now().UTC()) {
		return AdminTOTPRecoveryResult{}, ErrInvalidCredentials
	}
	keys, hashes, err := security.GenerateRecoveryKeys()
	if err != nil {
		return AdminTOTPRecoveryResult{}, err
	}
	acknowledgementID, err := security.RandomString(48)
	if err != nil {
		return AdminTOTPRecoveryResult{}, err
	}
	if err := s.store.ConfirmPendingAdminTOTP(ctx, adminID, hashes, security.HashToken(acknowledgementID), time.Now().UTC()); err != nil {
		return AdminTOTPRecoveryResult{}, err
	}
	return AdminTOTPRecoveryResult{RecoveryKeys: keys, AcknowledgementID: acknowledgementID}, nil
}

// AcknowledgeAdminRecoveryKeys activates a verified pending TOTP factor.
func (s *Service) AcknowledgeAdminRecoveryKeys(ctx context.Context, adminID int64, acknowledgementID string) error {
	if strings.TrimSpace(acknowledgementID) == "" {
		return ErrInvalidCredentials
	}
	wasEnabled, _ := s.TwoFactorEnabled(ctx, adminID)
	if err := s.store.AcknowledgeAdminMFA(ctx, adminID, security.HashToken(acknowledgementID), time.Now().UTC()); err != nil {
		return err
	}
	if !wasEnabled {
		s.notifyAdminTwoFactorChanged(ctx, adminID, true)
	}
	return nil
}

// AdminMFA reports active factors and the remaining one-time recovery keys.
func (s *Service) AdminMFA(ctx context.Context, adminID int64) (AdminMFAStatus, error) {
	return s.store.AdminMFAStatus(ctx, adminID)
}

// TwoFactorEnabled reports whether a Server Admin has any confirmed second
// factor that must be completed before a sign-in session is issued.
func (s *Service) TwoFactorEnabled(ctx context.Context, adminID int64) (bool, error) {
	status, err := s.AdminMFA(ctx, adminID)
	if err != nil {
		return false, err
	}
	return status.TOTPEnabled || status.PasskeyCount > 0, nil
}

// VerifyAdminSecondFactor validates an active TOTP or consumes a recovery key.
func (s *Service) VerifyAdminSecondFactor(ctx context.Context, adminID int64, code string) error {
	if s == nil || s.store == nil || s.mfaCipher == nil {
		return ErrInvalidCredentials
	}
	enrollment, err := s.store.AdminTOTP(ctx, adminID)
	if err != nil || !enrollment.Confirmed {
		return ErrInvalidCredentials
	}
	secret, err := s.mfaCipher.DecryptString(enrollment.SecretEncrypted)
	if err == nil && security.VerifyTOTP(secret, code, time.Now().UTC()) {
		return nil
	}
	used, err := s.store.ConsumeAdminRecoveryKey(ctx, adminID, code, time.Now().UTC())
	if err != nil {
		return err
	}
	if !used {
		return ErrInvalidCredentials
	}
	return nil
}

func (s *Service) verifyAdminLoginTOTP(ctx context.Context, adminID int64, code string) error {
	if s == nil || s.store == nil || s.mfaCipher == nil {
		return ErrInvalidCredentials
	}
	enrollment, err := s.store.AdminTOTP(ctx, adminID)
	if err != nil || !enrollment.Confirmed {
		return ErrInvalidCredentials
	}
	secret, err := s.mfaCipher.DecryptString(enrollment.SecretEncrypted)
	if err != nil || !security.VerifyTOTP(secret, code, time.Now().UTC()) {
		return ErrInvalidCredentials
	}
	return nil
}

// CompleteLoginTwoFactor consumes an admin partial-session after validating
// its second factor and then creates the full browser session. The challenge's
// resolved account and network metadata stay inside the admin service.
func (s *Service) CompleteLoginTwoFactor(ctx context.Context, partialToken, code string) (string, Admin, error) {
	challenge, account, err := s.verifyAdminLoginChallenge(ctx, partialToken, code)
	if err != nil {
		return "", Admin{}, err
	}
	if _, err := serverstore.New(s.store.db).ConsumePartialSession(ctx, partialToken, "admin", account.ID); err != nil {
		return "", Admin{}, ErrInvalidCredentials
	}
	if s.securityEvent != nil {
		s.securityEvent("audit.partial_session_token_consumed", map[string]any{"account_type": "admin"})
	}
	token, err := s.openSessionWithFactor(ctx, account.ID, challenge.IP, challenge.UserAgent, true)
	if err != nil {
		return "", Admin{}, err
	}
	s.notifyAdminLoginIfNew(ctx, account.ID, security.HashToken(token), challenge.IP, challenge.UserAgent)
	return token, account, nil
}

// CompleteLoginRecovery completes an admin browser login with one unused
// recovery key and returns the remaining count so the admin can replace them.
func (s *Service) CompleteLoginRecovery(ctx context.Context, partialToken, recoveryKey string) (string, Admin, int, error) {
	challenge, err := serverstore.New(s.store.db).PendingPartialSession(ctx, partialToken)
	if err != nil || challenge.AccountType != "admin" {
		return "", Admin{}, 0, ErrInvalidCredentials
	}
	account, err := s.store.AdminByID(ctx, challenge.AccountID)
	if err != nil || account.Disabled || (!middleware.IsAllowlisted(ctx) && (account.PermanentlyLocked || account.LockedUntil.After(time.Now().UTC()))) {
		return "", Admin{}, 0, ErrInvalidCredentials
	}
	claimed, remaining, err := s.store.ConsumeAdminPartialRecovery(ctx, partialToken, account.ID, recoveryKey)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			if err := s.recordAdminFactorFailure(ctx, account.ID); err != nil {
				return "", Admin{}, 0, err
			}
			return "", Admin{}, 0, ErrInvalidCredentials
		}
		return "", Admin{}, 0, err
	}
	token, err := s.openSessionWithIdentity(ctx, account.ID, claimed.IP, claimed.UserAgent, true, claimed.Source, claimed.IDPSID, claimed.IDPSub)
	if err != nil {
		return "", Admin{}, 0, err
	}
	if s.securityEvent != nil {
		s.securityEvent("audit.partial_session_token_consumed", map[string]any{"account_type": "admin", "method": "recovery_key"})
	}
	s.notifyAdminLoginIfNew(ctx, account.ID, security.HashToken(token), claimed.IP, claimed.UserAgent)
	return token, account, remaining, nil
}

// CompleteLoginAPITwoFactor consumes an admin partial-session and issues the
// 24-hour Bearer token required by API login. The challenge's account and
// network metadata stay inside the admin service.
func (s *Service) CompleteLoginAPITwoFactor(ctx context.Context, partialToken, code string) (string, Admin, error) {
	challenge, account, err := s.verifyAdminLoginChallenge(ctx, partialToken, code)
	if err != nil {
		return "", Admin{}, err
	}
	if _, err := serverstore.New(s.store.db).ConsumePartialSession(ctx, partialToken, "admin", account.ID); err != nil {
		return "", Admin{}, ErrInvalidCredentials
	}
	if s.securityEvent != nil {
		s.securityEvent("audit.partial_session_token_consumed", map[string]any{"account_type": "admin"})
	}
	secret, err := s.issueAdminLoginToken(ctx, account.ID)
	if err != nil {
		return "", Admin{}, err
	}
	if s.securityEvent != nil {
		s.securityEvent("audit.admin_api_login_token_issued", map[string]any{"account_id": security.HashToken("account:admin:" + strconv.FormatInt(account.ID, 10))[:12]})
	}
	s.notifyAdminLoginIfNew(ctx, account.ID, "", challenge.IP, challenge.UserAgent)
	return secret, account, nil
}

// CompleteLoginAPIRecovery completes an admin API login with one unused
// recovery key and returns the remaining count so the client can direct the
// admin to the security page to replace the keys.
func (s *Service) CompleteLoginAPIRecovery(ctx context.Context, partialToken, recoveryKey string) (string, Admin, int, error) {
	challenge, err := serverstore.New(s.store.db).PendingPartialSession(ctx, partialToken)
	if err != nil || challenge.AccountType != "admin" {
		return "", Admin{}, 0, ErrInvalidCredentials
	}
	account, err := s.store.AdminByID(ctx, challenge.AccountID)
	if err != nil || account.Disabled || (!middleware.IsAllowlisted(ctx) && (account.PermanentlyLocked || account.LockedUntil.After(time.Now().UTC()))) {
		return "", Admin{}, 0, ErrInvalidCredentials
	}
	claimed, remaining, err := s.store.ConsumeAdminPartialRecovery(ctx, partialToken, account.ID, recoveryKey)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			if err := s.recordAdminFactorFailure(ctx, account.ID); err != nil {
				return "", Admin{}, 0, err
			}
			return "", Admin{}, 0, ErrInvalidCredentials
		}
		return "", Admin{}, 0, err
	}
	secret, err := s.issueAdminLoginToken(ctx, account.ID)
	if err != nil {
		return "", Admin{}, 0, err
	}
	if s.securityEvent != nil {
		s.securityEvent("audit.partial_session_token_consumed", map[string]any{"account_type": "admin", "method": "recovery_key"})
	}
	s.notifyAdminLoginIfNew(ctx, account.ID, "", claimed.IP, claimed.UserAgent)
	return secret, account, remaining, nil
}

func (s *Service) issueAdminLoginToken(ctx context.Context, adminID int64) (string, error) {
	secret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	_, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE tokens SET name = 'login-replaced-' || id, revoked_at = ?
		 WHERE owner_type = ? AND owner_id = ? AND name = 'login'`,
		database.FormatTime(now), string(security.OwnerAdmin), adminID)
	if err != nil {
		return "", err
	}
	_, err = serverstore.New(s.store.db).CreateToken(ctx, model.Token{
		OwnerType: string(security.OwnerAdmin), OwnerID: adminID,
		Name: "login", Hash: security.HashToken(secret),
		Prefix: security.TokenPrefixDisplay(secret), Last4: security.TokenLast4(secret), Scope: string(security.ScopeGlobal),
		ExpiresAt: now.Add(24 * time.Hour),
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}

func (s *Service) verifyAdminLoginChallenge(ctx context.Context, partialToken, code string) (serverstore.PartialSession, Admin, error) {
	challenge, err := serverstore.New(s.store.db).PendingPartialSession(ctx, partialToken)
	if err != nil || challenge.AccountType != "admin" {
		return serverstore.PartialSession{}, Admin{}, ErrInvalidCredentials
	}
	account, err := s.store.AdminByID(ctx, challenge.AccountID)
	if err != nil || account.Disabled {
		return serverstore.PartialSession{}, Admin{}, ErrInvalidCredentials
	}
	if !middleware.IsAllowlisted(ctx) && (account.PermanentlyLocked || account.LockedUntil.After(time.Now().UTC())) {
		return serverstore.PartialSession{}, Admin{}, ErrInvalidCredentials
	}
	if err := s.verifyAdminLoginTOTP(ctx, account.ID, code); err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			if failureErr := s.recordAdminFactorFailure(ctx, account.ID); failureErr != nil {
				return serverstore.PartialSession{}, Admin{}, failureErr
			}
		}
		return serverstore.PartialSession{}, Admin{}, ErrInvalidCredentials
	}
	return challenge, account, nil
}

func (s *Service) recordAdminFactorFailure(ctx context.Context, adminID int64) error {
	if middleware.IsAllowlisted(ctx) {
		return nil
	}
	policy := serverstore.LockoutPolicy{
		SoftAttempts: s.lockout.SoftLockAttempts, SoftWindow: s.lockout.SoftLockWindow.Duration(), SoftDuration: s.lockout.SoftLockDuration.Duration(),
		HardAttempts: s.lockout.HardLockAttempts, HardWindow: s.lockout.HardLockWindow.Duration(), HardDuration: s.lockout.HardLockDuration.Duration(),
		PermanentAttempts: s.lockout.PermanentLockAttempts, PermanentWindow: s.lockout.PermanentLockWindow.Duration(),
	}
	event, err := serverstore.New(s.store.db).RecordAccountLoginFailureEvent(ctx, serverstore.AccountAdmin, adminID, policy, time.Now().UTC())
	if err != nil {
		return err
	}
	if event.Name != "" && s.securityEvent != nil {
		duration := event.Duration.String()
		if event.Permanent {
			duration = "permanent"
		}
		maskedID := security.HashToken("account:admin:" + strconv.FormatInt(adminID, 10))[:12]
		s.securityEvent(event.Name, map[string]any{"account_id": maskedID, "attempts": event.Attempts, "duration": duration})
	}
	return nil
}

// DisableAdminTOTP removes TOTP only after checking a current code or a
// one-time recovery key.
func (s *Service) DisableAdminTOTP(ctx context.Context, adminID int64, code string) error {
	before, _ := s.TwoFactorEnabled(ctx, adminID)
	if err := s.VerifyAdminSecondFactor(ctx, adminID, code); err != nil {
		return err
	}
	if err := s.store.DeleteAdminTOTP(ctx, adminID); err != nil {
		return err
	}
	stillEnabled, _ := s.TwoFactorEnabled(ctx, adminID)
	if before && !stillEnabled {
		s.notifyAdminTwoFactorChanged(ctx, adminID, false)
	}
	return nil
}

// RegenerateAdminRecoveryKeys replaces old keys after checking the factors
// enabled for the account and returns the replacement only once.
func (s *Service) RegenerateAdminRecoveryKeys(ctx context.Context, adminID int64, code string) ([]string, error) {
	status, err := s.AdminMFA(ctx, adminID)
	if err != nil {
		return nil, err
	}
	if status.TOTPEnabled {
		if err := s.verifyAdminLoginTOTP(ctx, adminID, code); err != nil {
			return nil, err
		}
	} else if status.PasskeyCount > 0 {
		return nil, ErrInvalidCredentials
	}
	return s.replaceAdminRecoveryKeys(ctx, adminID)
}

// RegenerateAdminRecoveryKeysWithPasskey replaces recovery keys after a
// password check by the caller and a validated one-use passkey assertion.
func (s *Service) RegenerateAdminRecoveryKeysWithPasskey(ctx context.Context, adminID int64, challengeID string, assertionJSON []byte) ([]string, error) {
	status, err := s.AdminMFA(ctx, adminID)
	if err != nil || status.PasskeyCount == 0 || status.TOTPEnabled {
		return nil, ErrInvalidCredentials
	}
	if err := s.VerifyAdminPasskeyReauthentication(ctx, adminID, challengeID, assertionJSON); err != nil {
		return nil, err
	}
	return s.replaceAdminRecoveryKeys(ctx, adminID)
}

func (s *Service) replaceAdminRecoveryKeys(ctx context.Context, adminID int64) ([]string, error) {
	keys, hashes, err := security.GenerateRecoveryKeys()
	if err != nil {
		return nil, err
	}
	if err := s.store.ReplaceAdminRecoveryCodeHashes(ctx, adminID, hashes); err != nil {
		return nil, err
	}
	return keys, nil
}
