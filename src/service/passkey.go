package service

import (
	"context"
	"encoding/base64"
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
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

const passkeyChallengeLifetime = 5 * time.Minute

// PasskeyRegistrationStart is the browser-visible part of a registration
// ceremony. The challenge ID is opaque and the library options contain only
// the WebAuthn public-key creation parameters.
type PasskeyRegistrationStart struct {
	Options     *protocol.CredentialCreation `json:"options"`
	ChallengeID string                       `json:"challenge_id"`
}

// PasskeyLoginStart contains browser assertion options and the opaque ID
// bound to one password-verified partial session.
type PasskeyLoginStart struct {
	Options     *protocol.CredentialAssertion `json:"options"`
	ChallengeID string                        `json:"challenge_id"`
}

// PasskeyInfo is the public management view of an active user credential.
type PasskeyInfo struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// passkeyWebAuthnUser adapts the regular-user account and its active
// credentials to the WebAuthn library without exposing database handles.
type passkeyWebAuthnUser struct {
	account     model.User
	credentials []webauthn.Credential
}

func (u passkeyWebAuthnUser) WebAuthnID() []byte {
	return []byte(strconv.FormatInt(u.account.ID, 10))
}

func (u passkeyWebAuthnUser) WebAuthnName() string { return u.account.Username }

func (u passkeyWebAuthnUser) WebAuthnDisplayName() string {
	if name := strings.TrimSpace(u.account.DisplayName); name != "" {
		return name
	}
	return u.account.Username
}

func (u passkeyWebAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

// BeginPasskeyRegistration verifies the user's password and binds a one-use
// registration challenge to the request's trusted origin and RP ID.
func (s *Service) BeginPasskeyRegistration(ctx context.Context, userID int64, password, origin string) (PasskeyRegistrationStart, error) {
	if !s.users().Auth.Allow2FA {
		return PasskeyRegistrationStart{}, ErrDisabled
	}
	if s.cipher == nil {
		return PasskeyRegistrationStart{}, errors.New("service: MFA encryption is unavailable")
	}
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return PasskeyRegistrationStart{}, mapStoreErr(err)
	}
	valid, verifyErr := security.VerifyPassword(password, account.PasswordHash)
	if verifyErr != nil || !valid {
		return PasskeyRegistrationStart{}, ErrInvalidCredentials
	}
	originURL, rpID, err := validatePasskeyOrigin(origin)
	if err != nil {
		return PasskeyRegistrationStart{}, err
	}
	keys, err := s.store.UserPasskeys(ctx, userID)
	if err != nil {
		return PasskeyRegistrationStart{}, err
	}
	credentials := make([]webauthn.Credential, 0, len(keys))
	exclusions := make([]protocol.CredentialDescriptor, 0, len(keys))
	for _, key := range keys {
		id, decodeErr := base64.RawURLEncoding.DecodeString(key.CredentialID)
		if decodeErr != nil {
			return PasskeyRegistrationStart{}, errors.New("service: stored passkey ID is invalid")
		}
		publicKey, decodeErr := base64.RawURLEncoding.DecodeString(key.PublicKey)
		if decodeErr != nil {
			return PasskeyRegistrationStart{}, errors.New("service: stored passkey public key is invalid")
		}
		transports := make([]protocol.AuthenticatorTransport, 0, len(key.Transports))
		for _, transport := range key.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(transport))
		}
		credentials = append(credentials, webauthn.Credential{
			ID: id, PublicKey: publicKey, Transport: transports,
			Authenticator: webauthn.Authenticator{SignCount: key.SignCount},
		})
		exclusions = append(exclusions, protocol.CredentialDescriptor{
			Type: protocol.PublicKeyCredentialType, CredentialID: protocol.URLEncodedBase64(id), Transport: transports,
		})
	}
	wa, err := newPasskeyWebAuthn(originURL, rpID, s.config.Server.ApplicationName)
	if err != nil {
		return PasskeyRegistrationStart{}, err
	}
	options, session, err := wa.BeginRegistration(passkeyWebAuthnUser{account: account, credentials: credentials},
		webauthn.WithExclusions(exclusions), webauthn.WithRegistrationOrigin(originURL))
	if err != nil {
		return PasskeyRegistrationStart{}, fmt.Errorf("service: begin passkey registration: %w", err)
	}
	challengeID, err := security.RandomString(48)
	if err != nil {
		return PasskeyRegistrationStart{}, err
	}
	encodedSession, err := json.Marshal(session)
	if err != nil {
		return PasskeyRegistrationStart{}, err
	}
	encodedOptions, err := json.Marshal(options)
	if err != nil {
		return PasskeyRegistrationStart{}, err
	}
	encryptedChallengeID, err := s.cipher.EncryptString(challengeID)
	if err != nil {
		return PasskeyRegistrationStart{}, err
	}
	now := s.now()
	saved, err := s.store.SavePasskeyChallenge(ctx, store.PasskeyChallenge{
		UserID: userID, ChallengeIDHash: security.HashToken(challengeID),
		ChallengeIDEncrypted: encryptedChallengeID, OptionsJSON: string(encodedOptions),
		Challenge: string(encodedSession), Origin: originURL, RPID: rpID,
		CreatedAt: now, ExpiresAt: now.Add(passkeyChallengeLifetime),
	})
	if err != nil {
		return PasskeyRegistrationStart{}, err
	}
	if saved.ChallengeIDHash == security.HashToken(challengeID) {
		return PasskeyRegistrationStart{Options: options, ChallengeID: challengeID}, nil
	}
	savedChallengeID, err := s.cipher.DecryptString(saved.ChallengeIDEncrypted)
	if err != nil || security.HashToken(savedChallengeID) != saved.ChallengeIDHash {
		return PasskeyRegistrationStart{}, errors.New("service: stored passkey challenge ID is invalid")
	}
	var savedOptions protocol.CredentialCreation
	if err := json.Unmarshal([]byte(saved.OptionsJSON), &savedOptions); err != nil {
		return PasskeyRegistrationStart{}, fmt.Errorf("service: decode saved passkey options: %w", err)
	}
	return PasskeyRegistrationStart{Options: &savedOptions, ChallengeID: savedChallengeID}, nil
}

// CompletePasskeyRegistration validates an attestation against the one-use
// server-side session, then stores the credential and recovery hashes in a
// pending state until the user acknowledges saving the keys.
func (s *Service) CompletePasskeyRegistration(ctx context.Context, userID int64, challengeID string, credentialJSON []byte, name string) (TwoFactorConfirmation, error) {
	if !s.users().Auth.Allow2FA {
		return TwoFactorConfirmation{}, ErrDisabled
	}
	name = strings.TrimSpace(name)
	if !validPasskeyName(name) || challengeID == "" || len(credentialJSON) == 0 {
		return TwoFactorConfirmation{}, ErrValidation
	}
	now := s.now()
	challenge, err := s.store.ConsumePasskeyChallenge(ctx, userID, security.HashToken(challengeID), now)
	if err != nil {
		return TwoFactorConfirmation{}, mapStoreErr(err)
	}
	if !now.Before(challenge.ExpiresAt) {
		return TwoFactorConfirmation{}, ErrNotFound
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.Challenge), &session); err != nil {
		return TwoFactorConfirmation{}, errors.New("service: stored WebAuthn session is invalid")
	}
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return TwoFactorConfirmation{}, mapStoreErr(err)
	}
	keys, err := s.store.UserPasskeys(ctx, userID)
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	credentials, _, err := webAuthnCredentials(keys)
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	wa, err := newPasskeyWebAuthn(challenge.Origin, challenge.RPID, s.config.Server.ApplicationName)
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(credentialJSON)
	if err != nil {
		return TwoFactorConfirmation{}, fmt.Errorf("%w: invalid passkey attestation", ErrValidation)
	}
	credential, err := wa.CreateCredential(passkeyWebAuthnUser{account: account, credentials: credentials}, session, parsed)
	if err != nil || credential == nil || !credential.Flags.UserVerified {
		return TwoFactorConfirmation{}, fmt.Errorf("%w: passkey attestation was rejected", ErrValidation)
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	publicKey := base64.RawURLEncoding.EncodeToString(credential.PublicKey)
	if credentialID == "" || publicKey == "" {
		return TwoFactorConfirmation{}, fmt.Errorf("%w: passkey credential is incomplete", ErrValidation)
	}
	codes, hashes, err := generateRecoveryCodes()
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	encodedHashes, err := json.Marshal(hashes)
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	acknowledgementID, err := security.RandomString(32)
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	transports := make([]string, 0, len(credential.Transport))
	for _, transport := range credential.Transport {
		transports = append(transports, string(transport))
	}
	if err := s.store.SavePendingPasskey(ctx, store.Passkey{
		UserID: userID, CredentialID: credentialID, PublicKey: publicKey,
		SignCount: credential.Authenticator.SignCount, Name: name, Transports: transports,
		SetupVerified: true, PendingExpires: now.Add(15 * time.Minute),
		AckHash:        security.HashToken(acknowledgementID),
		RecoveryDigest: security.HashToken(strings.Join(hashes, "\n")), RecoveryCodes: string(encodedHashes),
	}); err != nil {
		return TwoFactorConfirmation{}, mapStoreErr(err)
	}
	enabled, err := s.twoFactorEnabled(ctx, userID)
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	return TwoFactorConfirmation{
		RecoveryKeys: codes, AcknowledgementID: acknowledgementID, TwoFactorEnabled: enabled,
	}, nil
}

// BeginPartialPasskeyLogin creates an origin-bound assertion challenge for a
// user whose password was already verified and whose partial session is live.
func (s *Service) BeginPartialPasskeyLogin(ctx context.Context, partialToken, origin string) (PasskeyLoginStart, error) {
	if !s.users().Auth.Allow2FA {
		return PasskeyLoginStart{}, ErrDisabled
	}
	partial, err := s.store.PendingPartialSession(ctx, partialToken)
	if err != nil || partial.AccountType != "user" {
		return PasskeyLoginStart{}, ErrInvalidCredentials
	}
	account, err := s.store.UserByID(ctx, partial.AccountID)
	if err != nil || !account.Active() {
		return PasskeyLoginStart{}, ErrInvalidCredentials
	}
	enabled, err := s.TwoFactorEnabled(ctx, account.ID)
	if err != nil || !enabled {
		return PasskeyLoginStart{}, ErrInvalidCredentials
	}
	keys, err := s.store.UserPasskeys(ctx, account.ID)
	if err != nil {
		return PasskeyLoginStart{}, err
	}
	credentials, _, err := webAuthnCredentials(keys)
	if err != nil || len(credentials) == 0 {
		return PasskeyLoginStart{}, ErrInvalidCredentials
	}
	originURL, rpID, err := validatePasskeyOrigin(origin)
	if err != nil {
		return PasskeyLoginStart{}, err
	}
	wa, err := newPasskeyWebAuthn(originURL, rpID, s.config.Server.ApplicationName)
	if err != nil {
		return PasskeyLoginStart{}, err
	}
	options, session, err := wa.BeginLogin(
		passkeyWebAuthnUser{account: account, credentials: credentials},
		webauthn.WithLoginOrigin(originURL),
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return PasskeyLoginStart{}, fmt.Errorf("service: begin passkey login: %w", err)
	}
	challengeID, err := security.RandomString(48)
	if err != nil {
		return PasskeyLoginStart{}, err
	}
	encodedSession, err := json.Marshal(session)
	if err != nil {
		return PasskeyLoginStart{}, err
	}
	now := s.now()
	if err := s.store.SavePasskeyLoginChallenge(ctx, store.PasskeyLoginChallenge{
		ChallengeIDHash: security.HashToken(challengeID), PartialTokenHash: security.HashToken(partialToken),
		UserID: account.ID, SessionData: string(encodedSession), Origin: originURL, RPID: rpID,
		CreatedAt: now, ExpiresAt: now.Add(passkeyChallengeLifetime),
	}); err != nil {
		return PasskeyLoginStart{}, err
	}
	return PasskeyLoginStart{Options: options, ChallengeID: challengeID}, nil
}

// CompletePartialPasskeyLogin validates a WebAuthn assertion and atomically
// consumes the password-verified partial session before issuing a full one.
func (s *Service) CompletePartialPasskeyLogin(ctx context.Context, partialToken, challengeID string, credentialJSON []byte) (store.PartialSession, model.User, error) {
	if !s.users().Auth.Allow2FA || partialToken == "" || challengeID == "" || len(credentialJSON) == 0 {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	partial, err := s.store.PendingPartialSession(ctx, partialToken)
	if err != nil || partial.AccountType != "user" {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	now := s.now()
	challenge, err := s.store.ConsumePasskeyLoginChallenge(ctx,
		security.HashToken(partialToken), security.HashToken(challengeID), now)
	if err != nil || challenge.UserID != partial.AccountID {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	account, err := s.store.UserByID(ctx, partial.AccountID)
	if err != nil || !account.Active() {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	keys, err := s.store.UserPasskeys(ctx, account.ID)
	if err != nil {
		return store.PartialSession{}, model.User{}, err
	}
	credentials, _, err := webAuthnCredentials(keys)
	if err != nil {
		return store.PartialSession{}, model.User{}, err
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.SessionData), &session); err != nil {
		return store.PartialSession{}, model.User{}, errors.New("service: stored WebAuthn login session is invalid")
	}
	wa, err := newPasskeyWebAuthn(challenge.Origin, challenge.RPID, s.config.Server.ApplicationName)
	if err != nil {
		return store.PartialSession{}, model.User{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credentialJSON)
	if err != nil {
		if failureErr := s.recordTwoFactorLoginFailure(ctx, account.ID); failureErr != nil {
			return store.PartialSession{}, model.User{}, failureErr
		}
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	user := passkeyWebAuthnUser{account: account, credentials: credentials}
	credential, err := wa.ValidateLogin(user, session, parsed)
	if err != nil || credential == nil || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		if failureErr := s.recordTwoFactorLoginFailure(ctx, account.ID); failureErr != nil {
			return store.PartialSession{}, model.User{}, failureErr
		}
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	var matched *store.Passkey
	for i := range keys {
		id, decodeErr := base64.RawURLEncoding.DecodeString(keys[i].CredentialID)
		if decodeErr != nil {
			return store.PartialSession{}, model.User{}, errors.New("service: stored passkey ID is invalid")
		}
		if string(id) == string(credential.ID) {
			matched = &keys[i]
			break
		}
	}
	if matched == nil {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	if err := s.store.UpdateUserPasskeyUsage(ctx, account.ID, matched.ID, matched.SignCount, credential.Authenticator.SignCount, now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.PartialSession{}, model.User{}, ErrInvalidCredentials
		}
		return store.PartialSession{}, model.User{}, err
	}
	claimed, err := s.store.ConsumePartialSession(ctx, partialToken, "user", account.ID)
	if err != nil {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	s.recordPartialSessionConsumed(ctx, account.ID, "passkey")
	return claimed, account, nil
}

func validPasskeyName(name string) bool {
	runes := []rune(name)
	if len(runes) < 1 || len(runes) > 64 {
		return false
	}
	for _, r := range runes {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func webAuthnCredentials(keys []store.Passkey) ([]webauthn.Credential, []protocol.CredentialDescriptor, error) {
	credentials := make([]webauthn.Credential, 0, len(keys))
	exclusions := make([]protocol.CredentialDescriptor, 0, len(keys))
	for _, key := range keys {
		id, err := base64.RawURLEncoding.DecodeString(key.CredentialID)
		if err != nil {
			return nil, nil, errors.New("service: stored passkey ID is invalid")
		}
		publicKey, err := base64.RawURLEncoding.DecodeString(key.PublicKey)
		if err != nil {
			return nil, nil, errors.New("service: stored passkey public key is invalid")
		}
		transports := make([]protocol.AuthenticatorTransport, 0, len(key.Transports))
		for _, transport := range key.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(transport))
		}
		credentials = append(credentials, webauthn.Credential{
			ID: id, PublicKey: publicKey, Transport: transports,
			Authenticator: webauthn.Authenticator{SignCount: key.SignCount},
		})
		exclusions = append(exclusions, protocol.CredentialDescriptor{
			Type: protocol.PublicKeyCredentialType, CredentialID: protocol.URLEncodedBase64(id), Transport: transports,
		})
	}
	return credentials, exclusions, nil
}

func validatePasskeyOrigin(raw string) (string, string, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", "", fmt.Errorf("%w: invalid WebAuthn origin", ErrValidation)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" || (scheme != "https" && scheme != "http") {
		return "", "", fmt.Errorf("%w: invalid WebAuthn origin", ErrValidation)
	}
	if scheme != "https" && host != "localhost" && !net.ParseIP(host).IsLoopback() {
		return "", "", fmt.Errorf("%w: WebAuthn requires HTTPS", ErrValidation)
	}
	if u.Opaque != "" {
		return "", "", fmt.Errorf("%w: invalid WebAuthn origin", ErrValidation)
	}
	port := u.Port()
	if port != "" {
		number, parseErr := strconv.Atoi(port)
		if parseErr != nil || number < 1 || number > 65535 {
			return "", "", fmt.Errorf("%w: invalid WebAuthn origin", ErrValidation)
		}
	}
	origin := scheme + "://" + strings.ToLower(u.Host)
	return origin, host, nil
}

func newPasskeyWebAuthn(origin, rpID, displayName string) (*webauthn.WebAuthn, error) {
	if strings.TrimSpace(displayName) == "" {
		displayName = "redxt"
	}
	return webauthn.New(&webauthn.Config{
		RPID: rpID, RPDisplayName: displayName, RPOrigins: []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyChallengeLifetime},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyChallengeLifetime},
		},
	})
}

// ListPasskeys returns the caller's active credentials without public key
// material or WebAuthn credential identifiers.
func (s *Service) ListPasskeys(ctx context.Context, userID int64) ([]PasskeyInfo, error) {
	keys, err := s.store.UserPasskeys(ctx, userID)
	if err != nil {
		return nil, err
	}
	return passkeyInfos(keys), nil
}

// ListPasskeysPage returns one bounded safe passkey page and its total.
func (s *Service) ListPasskeysPage(ctx context.Context, userID int64, limit, offset int) ([]PasskeyInfo, int, error) {
	keys, total, err := s.store.UserPasskeysPage(ctx, userID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	return passkeyInfos(keys), total, nil
}

func passkeyInfos(keys []store.Passkey) []PasskeyInfo {
	result := make([]PasskeyInfo, 0, len(keys))
	for _, key := range keys {
		var lastUsed *time.Time
		if !key.LastUsedAt.IsZero() {
			lastUsed = &key.LastUsedAt
		}
		result = append(result, PasskeyInfo{
			ID: key.ID, Name: key.Name, CreatedAt: key.CreatedAt, LastUsedAt: lastUsed,
		})
	}
	return result
}

// RevokePasskey verifies the account password before removing one of the
// caller's active credentials.
func (s *Service) RevokePasskey(ctx context.Context, userID, passkeyID int64, password string) error {
	if passkeyID < 1 || strings.TrimSpace(password) == "" {
		return ErrValidation
	}
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return mapStoreErr(err)
	}
	valid, verifyErr := security.VerifyPassword(password, account.PasswordHash)
	if verifyErr != nil || !valid {
		return ErrInvalidCredentials
	}
	return mapStoreErr(s.store.DeleteUserPasskey(ctx, userID, passkeyID))
}
