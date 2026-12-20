package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/store"
)

// ReauthPasskeyStart contains assertion options and their opaque handle.
type ReauthPasskeyStart struct {
	ChallengeID string                        `json:"challenge_id"`
	PublicKey   *protocol.CredentialAssertion `json:"public_key"`
}

// BeginReauthPasskey issues an account- and credential-bound assertion
// challenge for a fresh identity proof.
func (s *Service) BeginReauthPasskey(ctx context.Context, userID int64, binding, origin string) (ReauthPasskeyStart, error) {
	if !s.users().Auth.Allow2FA || userID < 1 || binding == "" {
		return ReauthPasskeyStart{}, ErrInvalidCredentials
	}
	account, err := s.store.UserByID(ctx, userID)
	if err != nil || !account.Active() {
		return ReauthPasskeyStart{}, ErrInvalidCredentials
	}
	keys, err := s.store.UserPasskeys(ctx, userID)
	if err != nil || len(keys) == 0 {
		return ReauthPasskeyStart{}, ErrInvalidCredentials
	}
	credentials, _, err := webAuthnCredentials(keys)
	if err != nil {
		return ReauthPasskeyStart{}, err
	}
	originURL, rpID, err := validatePasskeyOrigin(origin)
	if err != nil {
		return ReauthPasskeyStart{}, err
	}
	wa, err := newPasskeyWebAuthn(originURL, rpID, s.config.Server.ApplicationName)
	if err != nil {
		return ReauthPasskeyStart{}, err
	}
	options, session, err := wa.BeginLogin(passkeyWebAuthnUser{account: account, credentials: credentials},
		webauthn.WithLoginOrigin(originURL), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return ReauthPasskeyStart{}, fmt.Errorf("service: begin reauthentication passkey: %w", err)
	}
	id, err := security.RandomString(48)
	if err != nil {
		return ReauthPasskeyStart{}, err
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		return ReauthPasskeyStart{}, err
	}
	now := s.now()
	if err := s.store.SaveReauthChallenge(ctx, store.WebAuthnChallenge{
		IDHash: security.HashToken(id), UserID: userID, Binding: binding, Challenge: session.Challenge,
		RPID: rpID, Origin: originURL, SessionData: string(encoded), CreatedAt: now, ExpiresAt: now.Add(passkeyChallengeLifetime),
	}); err != nil {
		return ReauthPasskeyStart{}, err
	}
	return ReauthPasskeyStart{ChallengeID: id, PublicKey: options}, nil
}

// Reauthenticate verifies the password and the account's required second
// factor, then records a fresh single-use proof for this credential binding.
func (s *Service) Reauthenticate(ctx context.Context, userID int64, binding, password, factorType, proof, challengeID string) (time.Time, error) {
	if userID < 1 || binding == "" || password == "" {
		return time.Time{}, ErrInvalidCredentials
	}
	account, err := s.store.UserByID(ctx, userID)
	if err != nil || !account.Active() {
		return time.Time{}, ErrInvalidCredentials
	}
	valid, err := security.VerifyPassword(password, account.PasswordHash)
	if err != nil || !valid {
		return time.Time{}, ErrInvalidCredentials
	}
	enabled, err := s.TwoFactorEnabled(ctx, userID)
	if err != nil {
		return time.Time{}, err
	}
	recoveryKey := ""
	if enabled {
		if proof == "" {
			return time.Time{}, ErrInvalidCredentials
		}
		switch factorType {
		case "totp":
			secret, enrollment, err := s.totpSecret(ctx, userID)
			if err != nil || !enrollment.Confirmed || !security.VerifyTOTP(secret, proof, s.now()) {
				return time.Time{}, ErrInvalidCredentials
			}
		case "recovery_key":
			recoveryKey = proof
		case "passkey":
			if challengeID == "" || !json.Valid([]byte(proof)) {
				return time.Time{}, ErrInvalidCredentials
			}
			if err := s.verifyReauthPasskey(ctx, userID, binding, challengeID, []byte(proof)); err != nil {
				return time.Time{}, ErrInvalidCredentials
			}
		default:
			return time.Time{}, ErrInvalidCredentials
		}
	} else if factorType != "" || proof != "" || challengeID != "" {
		return time.Time{}, ErrInvalidCredentials
	}
	if recoveryKey != "" {
		expires, matched, err := s.store.CreateReauthProofWithRecoveryKey(ctx, userID, binding, recoveryKey, s.now())
		if err != nil {
			return time.Time{}, err
		}
		if !matched {
			return time.Time{}, ErrInvalidCredentials
		}
		return expires, nil
	}
	return s.store.CreateReauthProof(ctx, userID, binding, s.now())
}

func (s *Service) verifyReauthPasskey(ctx context.Context, userID int64, binding, challengeID string, credentialJSON []byte) error {
	now := s.now()
	challenge, err := s.store.ConsumeReauthChallenge(ctx, userID, binding, security.HashToken(challengeID), now)
	if err != nil {
		return ErrInvalidCredentials
	}
	account, err := s.store.UserByID(ctx, userID)
	if err != nil || !account.Active() {
		return ErrInvalidCredentials
	}
	keys, err := s.store.UserPasskeys(ctx, userID)
	if err != nil {
		return err
	}
	credentials, _, err := webAuthnCredentials(keys)
	if err != nil {
		return err
	}
	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(challenge.SessionData), &session); err != nil {
		return errors.New("service: stored reauthentication session is invalid")
	}
	wa, err := newPasskeyWebAuthn(challenge.Origin, challenge.RPID, s.config.Server.ApplicationName)
	if err != nil {
		return err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(credentialJSON)
	if err != nil {
		return err
	}
	credential, err := wa.ValidateLogin(passkeyWebAuthnUser{account: account, credentials: credentials}, session, parsed)
	if err != nil || credential == nil || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return ErrInvalidCredentials
	}
	for _, key := range keys {
		id, err := base64.RawURLEncoding.DecodeString(key.CredentialID)
		if err != nil {
			return err
		}
		if string(id) == string(credential.ID) {
			return s.store.UpdateUserPasskeyUsage(ctx, userID, key.ID, key.SignCount, credential.Authenticator.SignCount, now)
		}
	}
	return ErrInvalidCredentials
}
