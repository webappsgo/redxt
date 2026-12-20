package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// challengeLifetime is how long a password reset or an email
// confirmation stays redeemable.
const challengeLifetime = 2 * time.Hour

// User returns one account by id.
func (s *Service) User(ctx context.Context, id int64) (model.User, error) {
	account, err := s.store.UserByID(ctx, id)
	return account, mapStoreErr(err)
}

// PasswordChangeRequired reports whether policy or an invite requires the
// account to change its password before using any other authenticated route.
func (s *Service) PasswordChangeRequired(ctx context.Context, userID int64) (bool, error) {
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return false, mapStoreErr(err)
	}
	return account.MustChangePassword, nil
}

// CompleteRequiredPasswordChange applies the current password policy to an
// account that is already restricted by must_change_pw. Browser sessions get
// a fresh session identifier after every other session is revoked. API token
// callers keep their existing token; the account flag is cleared in users.db.
func (s *Service) CompleteRequiredPasswordChange(ctx context.Context, userID int64, next string, rotateSession bool, ip, agent string) (string, error) {
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return "", mapStoreErr(err)
	}
	if !account.MustChangePassword {
		return "", ErrForbidden
	}
	if err := s.passwordPolicy().ValidatePassword(next); err != nil {
		return "", validationError(err.Error())
	}
	used, err := s.passwordRecentlyUsed(ctx, userID, next, account.PasswordHash)
	if err != nil {
		return "", err
	}
	if used {
		return "", validationError("Password was used recently")
	}
	hash, err := security.HashPassword(next)
	if err != nil {
		return "", err
	}
	if err := s.store.UpdatePasswordWithHistory(ctx, userID, hash, s.config.Server.Security.Password.HistoryCount); err != nil {
		return "", mapStoreErr(err)
	}
	if err := s.store.DeleteUserPasswordResets(ctx, userID); err != nil {
		return "", err
	}
	if !rotateSession {
		return "", nil
	}
	if err := s.store.DeleteUserSessions(ctx, userID); err != nil {
		return "", err
	}
	token, _, err := s.openSession(ctx, userID, ip, agent, true)
	if err != nil {
		return "", err
	}
	s.notifyUserEvent(ctx, userID, "password_changed", "Password changed", "Your account password was changed.", "/users/security", "password_changed", map[string]string{"method": "forced change", "ip": ip})
	return token, nil
}

func (s *Service) passwordExpired(account model.User) bool {
	days := s.config.Server.Security.Password.MaxAgeDays
	if days <= 0 {
		return false
	}
	changedAt := account.PasswordChangedAt
	if changedAt.IsZero() {
		return true
	}
	return !s.now().Before(changedAt.Add(time.Duration(days) * 24 * time.Hour))
}

func (s *Service) passwordRecentlyUsed(ctx context.Context, userID int64, next, currentHash string) (bool, error) {
	count := s.config.Server.Security.Password.HistoryCount
	if count <= 0 {
		return false, nil
	}
	hashes, err := s.store.PasswordHistory(ctx, userID, count)
	if err != nil {
		return false, err
	}
	for _, previous := range append(hashes, currentHash) {
		used, verifyErr := security.VerifyPassword(next, previous)
		if verifyErr == nil && used {
			return true, nil
		}
	}
	return false, nil
}

// PendingLoginChallenge resolves an unexpired password-verified challenge
// without exposing its account type to an unauthenticated caller.
func (s *Service) PendingLoginChallenge(ctx context.Context, token string) (store.PartialSession, error) {
	return s.store.PendingPartialSession(ctx, token)
}

// ProfileInput is the editable part of a profile.
type ProfileInput struct {
	DisplayName       string
	Bio               string
	Location          string
	Website           string
	AvatarURL         string
	Timezone          string
	NotificationEmail string
	Visibility        string
	OrgVisibility     bool
}

// UpdateProfile writes a user's own profile.
//
// Fields the operator has switched off in server.users.profile are
// cleared rather than rejected, so turning a field off removes the data
// already stored in it instead of leaving stale content published.
func (s *Service) UpdateProfile(ctx context.Context, userID int64, in ProfileInput) (model.User, error) {
	if strings.TrimSpace(in.AvatarURL) != "" {
		return model.User{}, validationError("external avatar URLs are unsupported; upload a raster image")
	}
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return model.User{}, mapStoreErr(err)
	}
	before := account

	profile := s.users().Profile

	account.DisplayName = strings.TrimSpace(in.DisplayName)
	if account.DisplayName == "" {
		account.DisplayName = account.Username
	}

	account.Bio = ""
	if profile.AllowBio {
		account.Bio = strings.TrimSpace(in.Bio)
	}
	account.Website = ""
	if profile.AllowWebsite {
		account.Website = strings.TrimSpace(in.Website)
	}
	account.Location = ""
	if profile.AllowLocation {
		account.Location = strings.TrimSpace(in.Location)
	}
	account.Timezone = strings.TrimSpace(in.Timezone)

	if trimmed := strings.TrimSpace(in.NotificationEmail); trimmed != "" {
		normalized, mailErr := user.ValidateEmail(trimmed)
		if mailErr != nil {
			return model.User{}, validationError(mailErr.Error())
		}
		account.NotificationEmail = normalized
	} else {
		account.NotificationEmail = ""
	}

	switch in.Visibility {
	case model.VisibilityPublic, model.VisibilityPrivate:
		account.Visibility = in.Visibility
	default:
		return model.User{}, validationError("visibility must be public or private")
	}
	account.OrgVisibility = in.OrgVisibility

	if err = s.store.UpdateProfile(ctx, account); err != nil {
		return model.User{}, mapStoreErr(err)
	}
	if account.DisplayName != before.DisplayName || account.Bio != before.Bio || account.Location != before.Location || account.Website != before.Website || account.Timezone != before.Timezone || account.NotificationEmail != before.NotificationEmail || account.Visibility != before.Visibility || account.OrgVisibility != before.OrgVisibility {
		s.notifyUserEvent(ctx, userID, "profile_updated", "Profile updated", "Your profile information was changed.", "/users/settings", "", nil)
	}
	return account, nil
}

// Preferences returns a user's saved preferences, or the documented
// defaults when they have never changed one.
func (s *Service) Preferences(ctx context.Context, userID int64) (model.Preferences, error) {
	prefs, err := s.store.Preferences(ctx, userID)
	return prefs, mapStoreErr(err)
}

// SavePreferences writes a user's preferences.
func (s *Service) SavePreferences(ctx context.Context, prefs model.Preferences) error {
	return mapStoreErr(s.store.SavePreferences(ctx, prefs))
}

// UserNotificationPreferences reads the caller's event and delivery choices.
func (s *Service) UserNotificationPreferences(ctx context.Context, userID int64) (model.UserNotificationPreferences, error) {
	prefs, err := s.store.UserNotificationPreferences(ctx, userID)
	return prefs, mapStoreErr(err)
}

// SaveUserNotificationPreferences persists the caller's optional event choices.
func (s *Service) SaveUserNotificationPreferences(ctx context.Context, userID int64, prefs model.UserNotificationPreferences) error {
	return mapStoreErr(s.store.SaveUserNotificationPreferences(ctx, userID, prefs))
}

// ChangePassword replaces a password after verifying the current one.
//
// Every session other than the one making the change is ended, because a
// password change is the response to a suspected compromise and leaving
// the attacker's session open would defeat it. The caller re-opens its
// own session afterwards.
func (s *Service) ChangePassword(ctx context.Context, userID int64, current, next string, requestIP ...string) error {
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return mapStoreErr(err)
	}

	ok, verifyErr := security.VerifyPassword(current, account.PasswordHash)
	if verifyErr != nil || !ok {
		return ErrInvalidCredentials
	}
	if err = s.passwordPolicy().ValidatePassword(next); err != nil {
		return validationError(err.Error())
	}

	historyCount := s.config.Server.Security.Password.HistoryCount
	used, err := s.passwordRecentlyUsed(ctx, userID, next, account.PasswordHash)
	if err != nil {
		return err
	}
	if used {
		return validationError("Password was used recently")
	}

	hash, err := security.HashPassword(next)
	if err != nil {
		return err
	}
	if err = s.store.UpdatePasswordWithHistory(ctx, userID, hash, historyCount); err != nil {
		return mapStoreErr(err)
	}
	ip := ""
	if len(requestIP) > 0 {
		ip = requestIP[0]
	}
	s.notifyUserEvent(ctx, userID, "password_changed", "Password changed", "Your account password was changed.", "/users/security", "password_changed", map[string]string{"method": "direct", "ip": ip})
	if wasLocked(account, s.now()) {
		s.recordPasswordResetUnlock(ctx, userID)
	}

	if err = s.store.DeleteUserPasswordResets(ctx, userID); err != nil {
		return err
	}
	return mapStoreErr(s.store.DeleteUserSessions(ctx, userID))
}

// StartPasswordReset issues a reset token for an identifier.
//
// The returned token is empty when no account matched. The caller must
// still report success to the requester either way: telling them whether
// the address is registered turns the reset form into an account
// enumeration oracle.
func (s *Service) StartPasswordReset(ctx context.Context, identifier string) (string, model.User, error) {
	account, found := s.lookupIdentifier(ctx, identifier)
	if !found || !account.Active() {
		return "", model.User{}, nil
	}

	token, err := security.RandomString(security.RandomLength)
	if err != nil {
		return "", model.User{}, err
	}
	if err = s.store.CreatePasswordReset(ctx, account.ID,
		security.HashToken(token), s.now().Add(challengeLifetime)); err != nil {
		return "", model.User{}, err
	}
	return token, account, nil
}

// CompletePasswordReset redeems a reset token and sets a new password.
func (s *Service) CompletePasswordReset(ctx context.Context, token, password string, requestIP ...string) error {
	challenge, err := s.store.PasswordReset(ctx, security.HashToken(token))
	if err != nil {
		return ErrInvalidCredentials
	}
	if !challenge.Usable(s.now()) {
		return ErrInvalidCredentials
	}
	account, err := s.store.UserByID(ctx, challenge.UserID)
	if err != nil {
		return ErrInvalidCredentials
	}
	if err = s.passwordPolicy().ValidatePassword(password); err != nil {
		return validationError(err.Error())
	}
	used, err := s.passwordRecentlyUsed(ctx, account.ID, password, account.PasswordHash)
	if err != nil {
		return err
	}
	if used {
		return validationError("Password was used recently")
	}

	// Consuming the challenge before writing the password makes the
	// single-use guard authoritative: two requests racing with the same
	// token cannot both reach the update.
	if err = s.store.ConsumePasswordReset(ctx, challenge.ID); err != nil {
		return ErrInvalidCredentials
	}

	hash, err := security.HashPassword(password)
	if err != nil {
		return err
	}
	if err = s.store.UpdatePasswordWithHistory(ctx, challenge.UserID, hash, s.config.Server.Security.Password.HistoryCount); err != nil {
		return mapStoreErr(err)
	}
	ip := ""
	if len(requestIP) > 0 {
		ip = requestIP[0]
	}
	s.notifyUserEvent(ctx, challenge.UserID, "password_changed", "Password changed", "Your account password was changed.", "/users/security", "password_changed", map[string]string{"method": "reset link", "ip": ip})
	if wasLocked(account, s.now()) {
		s.recordPasswordResetUnlock(ctx, challenge.UserID)
	}
	return mapStoreErr(s.store.DeleteUserSessions(ctx, challenge.UserID))
}

func wasLocked(account model.User, now time.Time) bool {
	return account.PermanentlyLocked || account.LockedUntil.After(now)
}

func (s *Service) recordPasswordResetUnlock(ctx context.Context, userID int64) {
	if s.securityEvent == nil {
		return
	}
	_ = s.securityEvent(ctx, "security.account_unlocked", map[string]any{
		"account_id":  maskedAccountID(store.AccountUser, userID),
		"unlocked_by": "password_reset",
	})
}

// StartEmailVerification issues a confirmation token for an address.
func (s *Service) StartEmailVerification(ctx context.Context, userID int64, email string) (string, error) {
	normalized, err := user.ValidateEmail(email)
	if err != nil {
		return "", validationError(err.Error())
	}

	token, err := security.RandomString(security.RandomLength)
	if err != nil {
		return "", err
	}
	if err = s.store.CreateEmailVerification(ctx, userID, normalized,
		security.HashToken(token), s.now().Add(challengeLifetime)); err != nil {
		return "", err
	}
	return token, nil
}

// ValidateEmailVerification checks whether a one-time link token can still be
// redeemed without consuming it, so scanners can open the confirmation page.
func (s *Service) ValidateEmailVerification(ctx context.Context, token string) error {
	challenge, err := s.store.EmailVerification(ctx, security.HashToken(token))
	if err != nil || challenge.UserType != "user" || challenge.Purpose != "account" || !challenge.Usable(s.now()) {
		return ErrInvalidCredentials
	}
	return nil
}

// CompleteEmailVerification redeems a confirmation token and activates
// the account if it was waiting on the address.
func (s *Service) CompleteEmailVerification(ctx context.Context, token string) (model.User, error) {
	challenge, err := s.store.EmailVerification(ctx, security.HashToken(token))
	if err != nil {
		return model.User{}, ErrInvalidCredentials
	}
	if challenge.UserType != "user" || challenge.Purpose != "account" || !challenge.Usable(s.now()) {
		return model.User{}, ErrInvalidCredentials
	}
	if err = s.store.ConsumeEmailVerification(ctx, challenge.ID); err != nil {
		return model.User{}, ErrInvalidCredentials
	}
	if err = s.store.MarkEmailVerified(ctx, challenge.UserID); err != nil {
		return model.User{}, mapStoreErr(err)
	}

	account, err := s.store.UserByID(ctx, challenge.UserID)
	if err != nil {
		return model.User{}, mapStoreErr(err)
	}
	if account.Status == model.StatusPending {
		if err = s.store.UpdateStatus(ctx, account.ID, model.StatusActive); err != nil {
			return model.User{}, mapStoreErr(err)
		}
		account.Status = model.StatusActive
	}
	return account, nil
}

// twoFactorEnabled reports whether a confirmed second factor gates this
// account's sign-in.
func (s *Service) twoFactorEnabled(ctx context.Context, userID int64) (bool, error) {
	if !s.users().Auth.Allow2FA {
		return false, nil
	}

	enrollment, err := s.store.TOTPForUser(ctx, userID)
	if err == nil && enrollment.Confirmed {
		return true, nil
	}
	if err != nil && !errors.Is(mapStoreErr(err), ErrNotFound) {
		return false, mapStoreErr(err)
	}
	passkeys, err := s.store.UserPasskeys(ctx, userID)
	if err != nil {
		return false, err
	}
	return len(passkeys) > 0, nil
}

// TwoFactorEnabled reports whether the account has a confirmed second
// factor, for the security page and the admin user list.
func (s *Service) TwoFactorEnabled(ctx context.Context, userID int64) (bool, error) {
	return s.twoFactorEnabled(ctx, userID)
}

// Enrollment is a started, unconfirmed second-factor setup.
type Enrollment struct {
	// Secret is the base32 seed, shown once so it can be typed in.
	Secret string
	// URI is the otpauth:// value the QR code encodes.
	URI string
}

// TwoFactorConfirmation contains recovery keys and the one-use ID that binds
// the later acknowledgment to this verified enrollment.
type TwoFactorConfirmation struct {
	RecoveryKeys      []string
	AcknowledgementID string
	TwoFactorEnabled  bool
}

// StartTwoFactor begins a TOTP enrollment.
//
// The seed is stored encrypted rather than hashed, because verifying a
// time-based code requires recomputing it, which requires the seed. That
// is the one secret in PART 34 that cannot be a one-way hash, and it is
// why server.security.encryption_key must be configured before 2FA can
// be offered.
func (s *Service) StartTwoFactor(ctx context.Context, userID int64, currentPassword string) (Enrollment, error) {
	if !s.users().Auth.Allow2FA {
		return Enrollment{}, ErrDisabled
	}
	if s.cipher == nil {
		return Enrollment{}, errors.New("service: encryption key required for two-factor enrollment")
	}

	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return Enrollment{}, mapStoreErr(err)
	}
	validPassword, verifyErr := security.VerifyPassword(currentPassword, account.PasswordHash)
	if verifyErr != nil || !validPassword {
		return Enrollment{}, ErrInvalidCredentials
	}
	enabled, err := s.TwoFactorEnabled(ctx, userID)
	if err != nil {
		return Enrollment{}, err
	}
	if enabled {
		return Enrollment{}, ErrForbidden
	}
	issuer := s.config.Server.ApplicationName
	if issuer == "" {
		issuer = "redxt"
	}

	now := s.now().UTC()
	if pending, pendingErr := s.store.TOTPForUser(ctx, userID); pendingErr == nil {
		if !pending.Confirmed && !pending.SetupVerified && now.Before(pending.PendingExpiresAt) {
			secret, decryptErr := s.cipher.DecryptString(pending.SecretEncrypted)
			if decryptErr != nil {
				return Enrollment{}, decryptErr
			}
			return Enrollment{Secret: secret, URI: security.TOTPProvisioningURI(issuer, account.Username, secret)}, nil
		}
	} else if !errors.Is(pendingErr, store.ErrNotFound) {
		return Enrollment{}, mapStoreErr(pendingErr)
	}
	secret, err := security.GenerateTOTPSecret()
	if err != nil {
		return Enrollment{}, err
	}
	encrypted, err := s.cipher.EncryptString(secret)
	if err != nil {
		return Enrollment{}, err
	}

	if err = s.store.SaveTOTP(ctx, store.TOTP{
		UserID:           userID,
		SecretEncrypted:  encrypted,
		KeyVersion:       s.cipher.Current().Version(),
		PendingExpiresAt: now.Add(15 * time.Minute),
	}); err != nil {
		return Enrollment{}, err
	}
	pending, err := s.store.TOTPForUser(ctx, userID)
	if err != nil {
		return Enrollment{}, err
	}
	secret, err = s.cipher.DecryptString(pending.SecretEncrypted)
	if err != nil {
		return Enrollment{}, err
	}

	return Enrollment{
		Secret: secret,
		URI:    security.TOTPProvisioningURI(issuer, account.Username, secret),
	}, nil
}

// ConfirmTwoFactor proves an enrollment by checking one code. An
// enrollment that is never confirmed never gates a sign-in, so an
// abandoned setup cannot lock a user out of their own account.
func (s *Service) ConfirmTwoFactor(ctx context.Context, userID int64, code string) (TwoFactorConfirmation, error) {
	secret, enrollment, err := s.totpSecret(ctx, userID)
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	now := s.now()
	if enrollment.Confirmed || enrollment.SetupVerified || enrollment.PendingExpiresAt.IsZero() || !now.Before(enrollment.PendingExpiresAt) || !security.VerifyTOTP(secret, code, now) {
		return TwoFactorConfirmation{}, ErrInvalidCredentials
	}
	codes, hashed, err := generateRecoveryCodes()
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	encoded, err := json.Marshal(hashed)
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	acknowledgementID, err := security.RandomString(32)
	if err != nil {
		return TwoFactorConfirmation{}, err
	}
	if err := s.store.ConfirmTOTP(ctx, userID, string(encoded), security.HashToken(acknowledgementID), now); err != nil {
		return TwoFactorConfirmation{}, mapStoreErr(err)
	}
	return TwoFactorConfirmation{RecoveryKeys: codes, AcknowledgementID: acknowledgementID}, nil
}

// AcknowledgeTwoFactor activates a verified enrollment after the user confirms
// that the one-time recovery keys were saved.
func (s *Service) AcknowledgeTwoFactor(ctx context.Context, userID int64, acknowledgementID string) error {
	return s.AcknowledgeTwoFactorFromIP(ctx, userID, acknowledgementID, "")
}

// AcknowledgeTwoFactorFromIP activates a verified enrollment after the user
// confirms that the one-time recovery keys were saved and includes the
// trusted request address in the security notification.
func (s *Service) AcknowledgeTwoFactorFromIP(ctx context.Context, userID int64, acknowledgementID, ip string) error {
	if acknowledgementID == "" {
		return ErrNotFound
	}
	hash := security.HashToken(acknowledgementID)
	err := s.store.AcknowledgeTOTP(ctx, userID, hash, s.now())
	if err == nil {
		s.notifyUserEvent(ctx, userID, "two_factor_changed", "Two-factor authentication enabled", "Two-factor authentication was enabled on your account.", "/users/security/2fa", "2fa_enabled", map[string]string{"method": "TOTP", "ip": ip})
		return nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return mapStoreErr(err)
	}
	err = mapStoreErr(s.store.AcknowledgeUserPasskey(ctx, userID, hash, s.now()))
	if err == nil {
		s.notifyUserEvent(ctx, userID, "two_factor_changed", "Two-factor authentication enabled", "Two-factor authentication was enabled on your account.", "/users/security/2fa", "2fa_enabled", map[string]string{"method": "passkey", "ip": ip})
	}
	return err
}

// RegenerateRecoveryKeys verifies both account factors before invalidating
// the existing recovery-key set and returning its replacement once.
func (s *Service) RegenerateRecoveryKeys(ctx context.Context, userID int64, password, code string) ([]string, error) {
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	validPassword, verifyErr := security.VerifyPassword(password, account.PasswordHash)
	if verifyErr != nil || !validPassword {
		return nil, ErrInvalidCredentials
	}
	secret, enrollment, err := s.totpSecret(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !enrollment.Confirmed || !security.VerifyTOTP(secret, code, s.now()) {
		return nil, ErrInvalidCredentials
	}
	codes, hashes, err := generateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(hashes)
	if err != nil {
		return nil, err
	}
	if err := s.store.ReplaceRecoveryCodes(ctx, userID, enrollment.RecoveryCodes, string(encoded)); err != nil {
		return nil, mapStoreErr(err)
	}
	return codes, nil
}

// VerifyTwoFactor checks a code or a recovery code against a pending
// session and completes it.
func (s *Service) VerifyTwoFactor(ctx context.Context, userID int64, sessionToken, code string) error {
	secret, enrollment, err := s.totpSecret(ctx, userID)
	if err != nil {
		return err
	}
	if !enrollment.Confirmed {
		return ErrInvalidCredentials
	}

	if !security.VerifyTOTP(secret, code, s.now()) {
		used, remaining, recoveryErr := s.consumeRecoveryCode(ctx, userID, code)
		if recoveryErr != nil {
			return recoveryErr
		}
		if !used {
			return ErrInvalidCredentials
		}
		s.notifyRecoveryKeyUsed(ctx, userID, remaining, "")
	}
	return mapStoreErr(s.store.MarkSessionTwoFactor(ctx, security.HashToken(sessionToken)))
}

// CompletePartialTwoFactor verifies a one-use login challenge without ever
// resolving it into a regular session before the second factor succeeds.
func (s *Service) CompletePartialTwoFactor(ctx context.Context, token, code string) (store.PartialSession, model.User, error) {
	partial, err := s.store.PendingPartialSession(ctx, token)
	if err != nil || partial.AccountType != "user" {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	account, err := s.store.UserByID(ctx, partial.AccountID)
	if err != nil || !account.Active() {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	enabled, err := s.TwoFactorEnabled(ctx, account.ID)
	if err != nil || !enabled {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	secret, enrollment, err := s.totpSecret(ctx, account.ID)
	if err != nil || !enrollment.Confirmed {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	if !security.VerifyTOTP(secret, code, s.now()) {
		if failureErr := s.recordTwoFactorLoginFailure(ctx, account.ID); failureErr != nil {
			return store.PartialSession{}, model.User{}, failureErr
		}
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	claimed, err := s.store.ConsumePartialSession(ctx, token, "user", account.ID)
	if err != nil {
		return store.PartialSession{}, model.User{}, ErrInvalidCredentials
	}
	s.recordPartialSessionConsumed(ctx, account.ID, "totp")
	return claimed, account, nil
}

// CompletePartialRecovery consumes one recovery key and claims a pending
// login challenge before opening any regular user credential.
func (s *Service) CompletePartialRecovery(ctx context.Context, token, key string) (store.PartialSession, model.User, int, error) {
	partial, err := s.store.PendingPartialSession(ctx, token)
	if err != nil || partial.AccountType != "user" {
		return store.PartialSession{}, model.User{}, 0, ErrInvalidCredentials
	}
	account, err := s.store.UserByID(ctx, partial.AccountID)
	if err != nil || !account.Active() {
		return store.PartialSession{}, model.User{}, 0, ErrInvalidCredentials
	}
	claimed, remaining, err := s.store.ConsumeUserPartialRecovery(ctx, token, account.ID, key)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			if err := s.recordTwoFactorLoginFailure(ctx, account.ID); err != nil {
				return store.PartialSession{}, model.User{}, 0, err
			}
			return store.PartialSession{}, model.User{}, 0, ErrInvalidCredentials
		}
		return store.PartialSession{}, model.User{}, 0, err
	}
	s.recordPartialSessionConsumed(ctx, account.ID, "recovery_key")
	s.notifyRecoveryKeyUsed(ctx, account.ID, remaining, partial.IP)
	return claimed, account, remaining, nil
}

func (s *Service) recordPartialSessionConsumed(ctx context.Context, userID int64, method string) {
	if s.securityEvent == nil {
		return
	}
	_ = s.securityEvent(ctx, "audit.partial_session_token_consumed", map[string]any{
		"account_type": "user", "account_id": maskedAccountID(store.AccountUser, userID), "method": method,
	})
}

// OpenSessionAfterPartialTwoFactor creates the full Regular User session only
// after CompletePartialTwoFactor has consumed a valid challenge.
func (s *Service) OpenSessionAfterPartialTwoFactor(ctx context.Context, partial store.PartialSession) (string, error) {
	if partial.AccountType != "user" || partial.AccountID < 1 {
		return "", ErrInvalidCredentials
	}
	account, err := s.store.UserByID(ctx, partial.AccountID)
	if err != nil || !account.Active() {
		return "", ErrInvalidCredentials
	}
	token, session, err := s.openSessionWithIdentity(ctx, account.ID, partial.IP, partial.UserAgent, true, partial.Source, partial.IDPSID, partial.IDPSub)
	if err == nil {
		s.notifyUserLoginIfNew(ctx, account.ID, session.ID, partial.IP, partial.UserAgent)
	}
	return token, err
}

// DisableTwoFactor removes a second factor after re-checking the
// password, so a borrowed session cannot strip the protection on its
// own.
func (s *Service) DisableTwoFactor(ctx context.Context, userID int64, password string) error {
	return s.DisableTwoFactorFromIP(ctx, userID, password, "")
}

// DisableTwoFactorFromIP removes a second factor after re-checking the
// password and reports the trusted request address in the security email.
func (s *Service) DisableTwoFactorFromIP(ctx context.Context, userID int64, password, ip string) error {
	account, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return mapStoreErr(err)
	}
	ok, verifyErr := security.VerifyPassword(password, account.PasswordHash)
	if verifyErr != nil || !ok {
		return ErrInvalidCredentials
	}
	if s.users().Auth.Require2FA {
		return ErrForbidden
	}
	if err = s.store.DeleteTOTP(ctx, userID); err != nil {
		return mapStoreErr(err)
	}
	s.notifyUserEvent(ctx, userID, "two_factor_changed", "Two-factor authentication disabled", "Two-factor authentication was removed from your account.", "/users/security/2fa", "2fa_disabled", map[string]string{"method": "password", "ip": ip})
	return nil
}

// totpSecret decrypts a user's stored seed.
func (s *Service) totpSecret(ctx context.Context, userID int64) (string, storedTOTP, error) {
	if s.cipher == nil {
		return "", storedTOTP{}, ErrDisabled
	}

	enrollment, err := s.store.TOTPForUser(ctx, userID)
	if err != nil {
		return "", storedTOTP{}, mapStoreErr(err)
	}
	secret, err := s.cipher.DecryptString(enrollment.SecretEncrypted)
	if err != nil {
		return "", storedTOTP{}, err
	}
	return secret, storedTOTP{
		Confirmed:        enrollment.Confirmed,
		SetupVerified:    enrollment.SetupVerified,
		PendingExpiresAt: enrollment.PendingExpiresAt,
		RecoveryCodes:    enrollment.RecoveryCodes,
	}, nil
}

// storedTOTP is the part of an enrollment the service reasons about,
// kept separate from the store row so the seed is not carried around
// after it has been decrypted.
type storedTOTP struct {
	Confirmed        bool
	SetupVerified    bool
	PendingExpiresAt time.Time
	RecoveryCodes    string
}

// consumeRecoveryCode spends a single-use recovery code, reporting
// whether one matched.
func (s *Service) consumeRecoveryCode(ctx context.Context, userID int64, submitted string) (bool, int, error) {
	matched, remaining, err := s.store.ConsumeUserRecoveryKey(ctx, userID, submitted, s.now())
	if err != nil {
		return false, 0, mapStoreErr(err)
	}
	return matched, remaining, nil
}

func (s *Service) notifyRecoveryKeyUsed(ctx context.Context, userID int64, remaining int, ip string) {
	vars := map[string]string{"keys_remaining": fmt.Sprint(remaining), "ip": ip}
	s.notifyUserEvent(ctx, userID, "recovery_key_used", "Recovery key used", recoveryNotificationText(remaining), "/users/security/recovery", "recovery_key_used", vars)
	if remaining <= 3 {
		s.notifyUserEvent(ctx, userID, "recovery_keys_low", "Recovery keys running low", recoveryNotificationText(remaining), "/users/security/recovery", "recovery_keys_low", map[string]string{"keys_remaining": fmt.Sprint(remaining)})
	}
}

// generateRecoveryCodes returns plaintext codes and their hashes. Only
// the hashes are stored, so a database read cannot recover a usable
// code.
func generateRecoveryCodes() ([]string, []string, error) {
	return security.GenerateRecoveryKeys()
}
