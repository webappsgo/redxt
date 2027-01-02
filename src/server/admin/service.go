package admin

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/notify"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// SessionLifetime is the absolute lifetime of an admin web session.
const SessionLifetime = 30 * 24 * time.Hour

var (
	// ErrSetupComplete reports that first-run setup already happened: at
	// least one admin row already exists, so CompleteSetup refuses to
	// create a second Primary Admin through the token path.
	ErrSetupComplete = errors.New("admin: setup already complete")
	// ErrInvalidSetupToken reports that the supplied setup token does not
	// match the hash minted at startup and shown once on the console.
	ErrInvalidSetupToken = errors.New("admin: invalid setup token")
	// ErrInvalidCredentials reports a login that failed for any reason.
	// Wrong username and wrong password are deliberately
	// indistinguishable to the caller, so a failed login never discloses
	// which admin usernames exist.
	ErrInvalidCredentials = errors.New("admin: invalid credentials")
	// ErrAccountDisabled reports a login attempt against a disabled
	// admin account.
	ErrAccountDisabled    = errors.New("admin: account disabled")
	ErrAccountLocked      = errors.New("admin: account locked")
	ErrInvalidPreferences = errors.New("admin: invalid appearance preferences")
	ErrInvalidPasskeyName = errors.New("admin: invalid passkey name")
)

type AccountLockedError struct {
	RetryAfter time.Duration
	Permanent  bool
}

func (e *AccountLockedError) Error() string { return ErrAccountLocked.Error() }

func (e *AccountLockedError) Unwrap() error { return ErrAccountLocked }

// Service implements the PART 17 admin account lifecycle and appearance
// preferences. Admin accounts and preferences live in users.db; admin
// sessions and other server state live in server.db.
type Service struct {
	store                     *Store
	serverDB                  *database.DB
	setupTokenPath            string
	lockout                   config.AccountLockout
	password                  config.PasswordPolicy
	sessionPolicy             config.SessionScope
	sessionExtendOnActivity   bool
	sessionMu                 sync.RWMutex
	partialSessionTTL         time.Duration
	mfaCipher                 *security.KeyRing
	securityEvent             func(string, map[string]any)
	notificationEmail         func(context.Context, string, string, map[string]string) error
	notificationWebhook       func(context.Context, notify.WebhookEvent) error
	emailVerificationRequired func() bool
	smtpAvailable             func(context.Context) bool
	notificationDefaults      map[string]bool
	notificationRetention     int
	adminBasePath             string
}

// PublishedBootAsset returns safe metadata only when an asset is currently published and verified.
func (s *Service) PublishedBootAsset(ctx context.Context, assetID int64) (BootAsset, error) {
	if s == nil || s.store == nil || assetID < 1 {
		return BootAsset{}, ErrNotFound
	}
	asset, err := s.store.BootAssetByID(ctx, assetID, false)
	if err != nil {
		return BootAsset{}, err
	}
	if asset.State != "published" || asset.VerificationStatus != "verified" {
		return BootAsset{}, ErrNotFound
	}
	return asset, nil
}

// ListPublishedBootAssets returns a bounded catalog page suitable for profile selectors.
func (s *Service) ListPublishedBootAssets(ctx context.Context, limit, offset int) ([]BootAsset, error) {
	if s == nil || s.store == nil {
		return nil, ErrNotFound
	}
	assets, err := s.store.ListBootAssets(ctx, limit, offset)
	if err != nil {
		return nil, err
	}
	published := make([]BootAsset, 0, len(assets))
	for _, asset := range assets {
		if asset.State == "published" && asset.VerificationStatus == "verified" {
			published = append(published, asset)
		}
	}
	return published, nil
}

// NewService returns a Service backed by users.db for admin accounts and
// server.db for admin sessions and app state.
func NewService(usersDB, serverDB *database.DB, policies ...config.AccountLockout) *Service {
	policy := config.DefaultConfig().Server.Security.AccountLockout
	if len(policies) > 0 {
		policy = policies[0]
	}
	defaults := config.DefaultConfig()
	return &Service{store: NewStoreWithSessionDB(usersDB, serverDB), serverDB: serverDB, setupTokenPath: filepath.Join(filepath.Dir(serverDB.Path()), security.SetupTokenFilename), lockout: policy, password: defaults.Server.Security.Password, sessionPolicy: defaults.Server.Session.Admin, sessionExtendOnActivity: defaults.Server.Session.ExtendOnActivity, partialSessionTTL: defaults.Server.Auth.PartialSessionTTL.Duration()}
}

// ServerDB returns the server-state database used for queued agent policy.
func (s *Service) ServerDB() *database.DB {
	if s == nil {
		return nil
	}
	return s.serverDB
}

// SetSetupTokenPath sets the config-directory location of the first-run token hash.
func (s *Service) SetSetupTokenPath(path string) { s.setupTokenPath = path }

// SetPasswordPolicy configures the shared password rules for admin accounts.
func (s *Service) SetPasswordPolicy(policy config.PasswordPolicy) { s.password = policy }

// SetSessionPolicy applies configured session expiry and activity behavior.
func (s *Service) SetSessionPolicy(policy config.Session) {
	admin := policy.Admin
	if admin.MaxAge > 0 && admin.IdleTimeout > 0 && admin.IdleTimeout <= admin.MaxAge {
		s.sessionMu.Lock()
		s.sessionPolicy = admin
		s.sessionExtendOnActivity = policy.ExtendOnActivity
		s.sessionMu.Unlock()
	}
}

func (s *Service) ExtendSessionOnActivity() bool {
	s.sessionMu.RLock()
	defer s.sessionMu.RUnlock()
	return s.sessionExtendOnActivity
}

// SetPartialSessionTTL applies the shared login challenge lifetime.
func (s *Service) SetPartialSessionTTL(ttl time.Duration) {
	if ttl > 0 {
		s.partialSessionTTL = ttl
	}
}

// VerifyBinaryBearer checks an admin-owned API token for binary download
// authorization without exposing token lookup details to the HTTP layer.
func (s *Service) VerifyBinaryBearer(ctx context.Context, presented, requiredScope string) bool {
	if s == nil || s.store == nil || strings.TrimSpace(presented) == "" {
		return false
	}
	info, err := security.ParseToken(presented)
	if err != nil || info.OwnerType != security.OwnerAdmin {
		return false
	}
	var tokenID, ownerID int64
	var scope string
	var revokedAt, expiresAt any
	err = database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&tokenID, &ownerID, &scope, &revokedAt, &expiresAt)
	}, `SELECT id, owner_id, scope, revoked_at, expires_at FROM tokens
		WHERE owner_type = ? AND token_hash = ?`, string(security.OwnerAdmin), security.HashToken(presented))
	if err != nil || !database.ScanTime(revokedAt).IsZero() {
		return false
	}
	if requiredScope != "" && scope != requiredScope {
		return false
	}
	if until := database.ScanTime(expiresAt); !until.IsZero() && !time.Now().Before(until) {
		return false
	}
	account, err := s.store.AdminByID(ctx, ownerID)
	if err != nil || account.Disabled {
		return false
	}
	_, _ = database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE tokens SET last_used_at = ? WHERE id = ?`, database.FormatTime(time.Now()), tokenID)
	return true
}

// ChangePassword verifies the current credential, enforces the configured
// policy, changes the Argon2id hash, and revokes all sessions except an
// optional authenticated current browser session.
func (s *Service) ChangePassword(ctx context.Context, adminID int64, current, next string, keepSessionHash ...string) error {
	admin, err := s.store.AdminByID(ctx, adminID)
	if err != nil {
		return ErrInvalidCredentials
	}
	valid, err := security.VerifyPassword(current, admin.PasswordHash)
	if err != nil || !valid {
		return ErrInvalidCredentials
	}
	if next == "" || next != strings.TrimSpace(next) {
		return user.ErrPasswordWhitespace
	}
	policy := user.PasswordPolicy{
		MinLength: s.password.MinLength, RequireUppercase: s.password.RequireUppercase,
		RequireLowercase: s.password.RequireLowercase, RequireNumber: s.password.RequireNumber,
		RequireSpecial: s.password.RequireSpecial,
	}
	if err := policy.ValidatePassword(next); err != nil {
		return err
	}
	if s.password.HistoryCount > 0 {
		history, err := s.store.PasswordHistory(ctx, adminID, s.password.HistoryCount)
		if err != nil {
			return err
		}
		for _, previous := range append(history, admin.PasswordHash) {
			used, verifyErr := security.VerifyPassword(next, previous)
			if verifyErr == nil && used {
				return user.ErrPasswordRecentlyUsed
			}
		}
	}
	hash, err := security.HashPassword(next)
	if err != nil {
		return err
	}
	if err := s.store.UpdateAdminPassword(ctx, adminID, hash, s.password.HistoryCount, keepSessionHash...); err != nil {
		return err
	}
	s.notifyAdminWebhook(ctx, "password_changed", "Admin password changed", "The password for an admin account was changed.", "warning", "")
	s.notifyAdminEvent(ctx, adminID, "password_changed", "Admin password changed", "The password for your admin account was changed.", "/security", "password_changed", map[string]string{
		"method": "password", "timestamp": time.Now().UTC().Format(time.RFC1123),
	})
	return database.RotateSecret(ctx, s.serverDB, security.SecretCSRF, security.GenerateSecret, time.Hour)
}

// PasswordChangeRequired reports whether the account is currently restricted
// to the forced password-change flow.
func (s *Service) PasswordChangeRequired(ctx context.Context, adminID int64) (bool, error) {
	admin, err := s.store.AdminByID(ctx, adminID)
	if err != nil {
		return false, err
	}
	return admin.MustChangePassword, nil
}

// CompleteRequiredPasswordChange applies the full password policy and history
// check, updates the account atomically, and optionally replaces its browser
// session. Bearer credentials remain valid and become unrestricted in place.
func (s *Service) CompleteRequiredPasswordChange(ctx context.Context, adminID int64, next string, rotateSession bool, ip, agent string) (string, error) {
	account, err := s.store.AdminByID(ctx, adminID)
	if err != nil {
		return "", ErrInvalidCredentials
	}
	if !account.MustChangePassword {
		return "", ErrInvalidCredentials
	}
	if next == "" || next != strings.TrimSpace(next) {
		return "", user.ErrPasswordWhitespace
	}
	policy := user.PasswordPolicy{
		MinLength: s.password.MinLength, RequireUppercase: s.password.RequireUppercase,
		RequireLowercase: s.password.RequireLowercase, RequireNumber: s.password.RequireNumber,
		RequireSpecial: s.password.RequireSpecial,
	}
	if err := policy.ValidatePassword(next); err != nil {
		return "", err
	}
	if s.password.HistoryCount > 0 {
		history, err := s.store.PasswordHistory(ctx, adminID, s.password.HistoryCount)
		if err != nil {
			return "", err
		}
		for _, previous := range append(history, account.PasswordHash) {
			used, verifyErr := security.VerifyPassword(next, previous)
			if verifyErr == nil && used {
				return "", user.ErrPasswordRecentlyUsed
			}
		}
	}
	hash, err := security.HashPassword(next)
	if err != nil {
		return "", err
	}
	if err := s.store.UpdateAdminPassword(ctx, adminID, hash, s.password.HistoryCount); err != nil {
		return "", err
	}
	if s.securityEvent != nil {
		s.securityEvent("audit.admin_password_changed", map[string]any{"account_type": "admin"})
	}
	if rotateSession {
		return s.openSessionWithFactor(ctx, adminID, ip, agent, true)
	}
	return "", nil
}

func (s *Service) SetSecurityEvent(record func(string, map[string]any)) {
	s.securityEvent = record
}

// SetNotificationDelivery configures event mail and storage policy for admin notifications.
func (s *Service) SetNotificationDelivery(basePath string, retention int, defaults map[string]bool, email func(context.Context, string, string, map[string]string) error) {
	s.adminBasePath = strings.TrimRight(basePath, "/")
	s.notificationRetention = retention
	s.notificationDefaults = cloneBoolMap(defaults)
	s.notificationEmail = email
}

// SetWebhookDelivery configures the durable summary-only webhook enqueue path.
func (s *Service) SetWebhookDelivery(deliver func(context.Context, notify.WebhookEvent) error) {
	s.notificationWebhook = deliver
}

// NeedsSetup reports whether no Server Admin exists yet, meaning the
// first-run setup wizard must run before the admin panel accepts a
// login.
func (s *Service) NeedsSetup(ctx context.Context) (bool, error) {
	var complete int
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&complete) },
		`SELECT setup_complete FROM admin_setup_state WHERE id = 1`)
	if err != nil {
		return false, err
	}
	return complete == 0, nil
}

// CompleteSetup verifies the one-time setup token against the hash
// minted at startup, then creates the first (Primary) admin with the
// supplied credentials. It refuses if an admin already exists, so the
// token cannot be replayed to create a second account after setup.
func (s *Service) CompleteSetup(ctx context.Context, token, username, email, password string) (Admin, error) {
	needsSetup, err := s.NeedsSetup(ctx)
	if err != nil {
		return Admin{}, err
	}
	if !needsSetup {
		return Admin{}, ErrSetupComplete
	}

	storedHash, err := security.ReadSetupTokenHash(s.setupTokenPath)
	if err != nil {
		return Admin{}, ErrInvalidSetupToken
	}
	if !security.VerifyTokenHash(token, storedHash) {
		return Admin{}, ErrInvalidSetupToken
	}
	username, err = user.ValidateAdminName(username)
	if err != nil {
		return Admin{}, ErrConflict
	}
	if err := (user.PasswordPolicy{
		MinLength: s.password.MinLength, RequireUppercase: s.password.RequireUppercase,
		RequireLowercase: s.password.RequireLowercase, RequireNumber: s.password.RequireNumber,
		RequireSpecial: s.password.RequireSpecial,
	}).ValidatePassword(password); err != nil {
		return Admin{}, err
	}

	hash, err := security.HashPassword(password)
	if err != nil {
		return Admin{}, err
	}

	account, err := s.store.CreateAdmin(ctx, Admin{
		Username:     username,
		Email:        email,
		PasswordHash: hash,
	})
	if err != nil {
		return Admin{}, err
	}
	if _, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE admin_setup_state SET setup_complete = 1, admin_id = ?, account_done = 1,
			config_done = 1, security_done = 1, services_done = 1, token_acknowledged = 1,
			updated_at = CURRENT_TIMESTAMP WHERE id = 1`, account.ID); err != nil {
		return Admin{}, err
	}
	if err := security.RemoveSetupTokenHash(s.setupTokenPath); err != nil {
		return Admin{}, err
	}
	return account, nil
}

// ReauthenticatePrimary consumes the one-time token created by a restore and
// opens a session for the preserved Primary Admin without changing any
// account credentials or settings.
func (s *Service) ReauthenticatePrimary(ctx context.Context, token, ip, agent string) (string, Admin, error) {
	var pending int
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&pending) },
		`SELECT pending FROM restore_reauth_state WHERE id = 1`)
	if err != nil || pending != 1 {
		return "", Admin{}, ErrInvalidSetupToken
	}
	storedHash, storedVersion, _, err := database.GetSecret(ctx, s.serverDB, security.SecretRestoreReauthToken)
	if err != nil || !security.VerifyTokenHash(token, storedHash) {
		return "", Admin{}, ErrInvalidSetupToken
	}
	primary, err := s.store.PrimaryAdmin(ctx)
	if err != nil {
		return "", Admin{}, ErrInvalidSetupToken
	}
	if primary.Disabled {
		return "", Admin{}, ErrAccountDisabled
	}
	sessionToken, err := s.openSession(ctx, primary.ID, ip, agent)
	if err != nil {
		return "", Admin{}, err
	}
	consumedToken, err := security.GenerateSetupToken()
	if err != nil {
		_ = s.store.DeleteSession(ctx, security.HashToken(sessionToken))
		return "", Admin{}, err
	}
	now := database.FormatTime(time.Now().UTC())
	err = database.WithTransaction(ctx, s.serverDB, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE restore_reauth_state SET pending = 0, updated_at = ?
			 WHERE id = 1 AND pending = 1`, now)
		if err != nil {
			return err
		}
		claimed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if claimed != 1 {
			return ErrInvalidSetupToken
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE app_secrets SET expires_at = ? WHERE name = ? AND version = ?`,
			now, security.SecretRestoreReauthToken, storedVersion); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO app_secrets (name, version, value, created_at) VALUES (?, ?, ?, ?)`,
			security.SecretRestoreReauthToken, storedVersion+1, security.HashToken(consumedToken), now)
		return err
	})
	if err != nil {
		_ = s.store.DeleteSession(ctx, security.HashToken(sessionToken))
		return "", Admin{}, err
	}
	return sessionToken, primary, nil
}

// Login verifies a username/password pair and, on success, issues a
// session token. The plaintext token is returned once; only its
// SHA-256 hash is persisted.
func (s *Service) Login(ctx context.Context, username, password, ip, agent string) (string, Admin, error) {
	found, err := s.store.AdminByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// Run the same Argon2id verification path against a fixed
			// hash even on an unknown username, so the response time
			// does not disclose which usernames exist.
			_, _ = security.VerifyPassword(password, argon2idDecoyHash)
			return "", Admin{}, ErrInvalidCredentials
		}
		return "", Admin{}, err
	}
	if found.Disabled {
		return "", Admin{}, ErrAccountDisabled
	}
	trustedIP := middleware.IsAllowlisted(ctx)
	if !trustedIP && (found.PermanentlyLocked || found.LockedUntil.After(time.Now().UTC())) {
		return "", Admin{}, &AccountLockedError{
			RetryAfter: max(0, found.LockedUntil.Sub(time.Now().UTC())),
			Permanent:  found.PermanentlyLocked,
		}
	}

	ok, err := security.VerifyPassword(password, found.PasswordHash)
	if err != nil || !ok {
		if !trustedIP {
			policy := serverstore.LockoutPolicy{
				SoftAttempts: s.lockout.Soft.Attempts, SoftWindow: 15 * time.Minute, SoftDuration: s.lockout.Soft.Duration.Duration(),
				HardAttempts: s.lockout.Hard.Attempts, HardWindow: time.Hour, HardDuration: s.lockout.Hard.Duration.Duration(),
				PermanentAttempts: s.lockout.Permanent.Attempts, PermanentWindow: 24 * time.Hour,
			}
			event, failureErr := serverstore.New(s.store.db).RecordAccountLoginFailureEvent(ctx, serverstore.AccountAdmin, found.ID, policy, time.Now().UTC())
			if failureErr != nil {
				return "", Admin{}, failureErr
			}
			if event.Name != "" && s.securityEvent != nil {
				maskedID := security.HashToken("account:admin:" + strconv.FormatInt(found.ID, 10))[:12]
				duration := event.Duration.String()
				if event.Permanent {
					duration = "permanent"
				}
				s.securityEvent(event.Name, map[string]any{
					"account_id": maskedID,
					"attempts":   event.Attempts,
					"duration":   duration,
				})
			}
		}
		return "", Admin{}, ErrInvalidCredentials
	}
	if needs, rehashErr := security.NeedsRehash(found.PasswordHash, security.DefaultParams()); rehashErr == nil && needs {
		if newHash, hashErr := security.HashPassword(password); hashErr == nil {
			_ = s.store.RehashAdminPassword(ctx, found.ID, found.PasswordHash, newHash)
		}
	}
	if s.password.MaxAgeDays > 0 && (found.PasswordChangedAt.IsZero() || !time.Now().UTC().Before(found.PasswordChangedAt.AddDate(0, 0, s.password.MaxAgeDays))) {
		if err := s.store.RequirePasswordChange(ctx, found.ID); err != nil {
			return "", Admin{}, err
		}
		found.MustChangePassword = true
	}

	if err := s.store.RecordLoginSuccess(ctx, found.ID); err != nil {
		return "", Admin{}, err
	}
	if enabled, err := s.TwoFactorEnabled(ctx, found.ID); err != nil {
		return "", Admin{}, err
	} else if enabled {
		partial, err := serverstore.New(s.store.db).CreatePartialSession(ctx, "admin", found.ID, ip, agent, s.partialSessionTTL)
		if err != nil {
			return "", Admin{}, err
		}
		if s.securityEvent != nil {
			s.securityEvent("audit.partial_session_token_issued", map[string]any{"account_type": "admin"})
		}
		return partial, found, nil
	}

	token, err := s.openSession(ctx, found.ID, ip, agent)
	if err != nil {
		return "", Admin{}, err
	}
	s.notifyAdminLoginIfNew(ctx, found.ID, security.HashToken(token), ip, agent)
	return token, found, nil
}

// LoginAPI verifies admin credentials and returns either a short-lived
// partial challenge or a 24-hour API login token. The boolean indicates that
// the returned token is a partial challenge rather than an adm_ token.
func (s *Service) LoginAPI(ctx context.Context, username, password, ip, agent string) (string, Admin, bool, error) {
	token, account, err := s.Login(ctx, username, password, ip, agent)
	if err != nil {
		return "", Admin{}, false, err
	}
	if _, err := serverstore.New(s.store.db).PendingPartialSession(ctx, token); err == nil {
		return token, account, true, nil
	}
	if err := s.store.DeleteSession(ctx, security.HashToken(token)); err != nil {
		return "", Admin{}, false, err
	}
	secret, err := s.issueAdminLoginToken(ctx, account.ID)
	if err != nil {
		return "", Admin{}, false, err
	}
	if s.securityEvent != nil {
		s.securityEvent("audit.admin_api_login_token_issued", map[string]any{"account_id": security.HashToken("account:admin:" + strconv.FormatInt(account.ID, 10))[:12]})
	}
	return secret, account, false, nil
}

// RevokeAdminLoginToken removes the short-lived API login token when a
// second-factor policy prevents the password-only login from completing.
func (s *Service) RevokeAdminLoginToken(ctx context.Context, adminID int64) error {
	if s == nil || s.store == nil || adminID < 1 {
		return ErrInvalidCredentials
	}
	_, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE tokens SET revoked_at = ? WHERE owner_type = ? AND owner_id = ? AND name = 'login' AND revoked_at IS NULL`,
		database.FormatTime(time.Now().UTC()), string(security.OwnerAdmin), adminID)
	return err
}

// RevokeAdminSession invalidates a session that cannot satisfy the current
// authentication policy.
func (s *Service) RevokeAdminSession(ctx context.Context, token string) error {
	if s == nil || s.store == nil || token == "" {
		return ErrInvalidCredentials
	}
	return s.store.DeleteSession(ctx, security.HashToken(token))
}

// openSession issues a session token and stores its hash.
func (s *Service) openSession(ctx context.Context, adminID int64, ip, agent string) (string, error) {
	return s.openSessionWithFactor(ctx, adminID, ip, agent, false)
}

func (s *Service) openSessionWithFactor(ctx context.Context, adminID int64, ip, agent string, twoFactorOK bool) (string, error) {
	return s.openSessionWithIdentity(ctx, adminID, ip, agent, twoFactorOK, "local", "", "")
}

// OpenExternalSession creates a Server Admin session attributed to its provider.
func (s *Service) OpenExternalSession(ctx context.Context, adminID int64, ip, agent, source, idpSID, idpSub string, twoFactorOK bool) (string, error) {
	if source == "" || source == "local" || adminID < 1 {
		return "", ErrInvalidCredentials
	}
	return s.openSessionWithIdentity(ctx, adminID, ip, agent, twoFactorOK, source, idpSID, idpSub)
}

// ExternalSessionByToken returns the provider attribution for a live admin session.
func (s *Service) ExternalSessionByToken(ctx context.Context, token string) (Session, error) {
	if token == "" {
		return Session{}, ErrInvalidCredentials
	}
	session, err := s.store.SessionByHash(ctx, security.HashToken(token))
	if err != nil || session.Expired(time.Now().UTC()) {
		return Session{}, ErrInvalidCredentials
	}
	return session, nil
}

// ExternalLogoutIdentity returns the stable external identity and latest matching IdP session.
func (s *Service) ExternalLogoutIdentity(ctx context.Context, adminID int64) (string, string, string, error) {
	account, err := s.store.AdminByID(ctx, adminID)
	if err != nil || account.Source == "local" || account.Source == "" || account.ExternalID == "" {
		return "", "", "", ErrInvalidCredentials
	}
	sessions, err := s.store.ListSessions(ctx, adminID)
	if err != nil {
		return "", "", "", err
	}
	for _, session := range sessions {
		if session.Source == account.Source && session.IDPSID != "" {
			return account.Source, account.ExternalID, session.IDPSID, nil
		}
	}
	return account.Source, account.ExternalID, "", nil
}

// RevokeIDPSessions ends external admin sessions matching an IdP identity.
func (s *Service) RevokeIDPSessions(ctx context.Context, source, sid, sub string) (int64, error) {
	return s.store.RevokeIDPSessions(ctx, source, sid, sub)
}

func (s *Service) openSessionWithIdentity(ctx context.Context, adminID int64, ip, agent string, twoFactorOK bool, source, idpSID, idpSub string) (string, error) {
	token, err := security.RandomString(security.RandomLength)
	if err != nil {
		return "", err
	}

	now := time.Now().UTC().Truncate(time.Second)
	_, err = s.store.CreateSession(ctx, Session{
		AdminID:     adminID,
		Hash:        security.HashToken(token),
		IP:          ip,
		UserAgent:   agent,
		Source:      source,
		IDPSID:      idpSID,
		IDPSub:      idpSub,
		TwoFactorOK: twoFactorOK,
		CreatedAt:   now,
		LastActive:  now,
		ExpiresAt:   now.Add(s.adminSessionMaxAge()),
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// CurrentAdmin resolves a session token to its admin, or reports
// ErrInvalidCredentials if the token is unknown or expired.
func (s *Service) CurrentAdmin(ctx context.Context, token string) (Admin, error) {
	return s.currentAdmin(ctx, token, true)
}

// CurrentAdminReadOnly resolves a session without updating its activity
// timestamp.
func (s *Service) CurrentAdminReadOnly(ctx context.Context, token string) (Admin, error) {
	return s.currentAdmin(ctx, token, false)
}

func (s *Service) currentAdmin(ctx context.Context, token string, touch bool) (Admin, error) {
	sess, err := s.store.SessionByHash(ctx, security.HashToken(token))
	if err != nil {
		return Admin{}, ErrInvalidCredentials
	}
	now := time.Now().UTC()
	sessionPolicy := s.sessionPolicySnapshot()
	lastActive := sess.LastActive
	if lastActive.IsZero() {
		lastActive = sess.CreatedAt
	}
	if sess.Expired(now) || (sessionPolicy.IdleTimeout > 0 && now.Sub(lastActive) >= sessionPolicy.IdleTimeout.Duration()) {
		return Admin{}, ErrInvalidCredentials
	}
	found, err := s.store.AdminByID(ctx, sess.AdminID)
	if err != nil {
		return Admin{}, ErrInvalidCredentials
	}
	if found.Disabled {
		return Admin{}, ErrAccountDisabled
	}
	if touch {
		_ = s.store.TouchSession(ctx, sess.Hash)
	}
	return found, nil
}

func (s *Service) adminSessionMaxAge() time.Duration {
	policy := s.sessionPolicySnapshot()
	if policy.MaxAge > 0 {
		return policy.MaxAge.Duration()
	}
	return SessionLifetime
}

func (s *Service) sessionPolicySnapshot() config.SessionScope {
	s.sessionMu.RLock()
	defer s.sessionMu.RUnlock()
	return s.sessionPolicy
}

// Logout ends one session.
func (s *Service) Logout(ctx context.Context, token string) error {
	hash := security.HashToken(token)
	session, sessionErr := s.store.SessionByHash(ctx, hash)
	err := s.store.DeleteSession(ctx, hash)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err == nil && sessionErr == nil {
		s.notifyOtherAdmins(ctx, session.AdminID, "admin_logout", "Another admin logged out", "Another server administrator signed out.")
	}
	return err
}

// LogoutAdminAPIToken revokes the presented Server Admin bearer credential.
func (s *Service) LogoutAdminAPIToken(ctx context.Context, token string) error {
	if s == nil || s.store == nil || token == "" {
		return ErrInvalidCredentials
	}
	_, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite,
		`UPDATE tokens SET revoked_at = ? WHERE owner_type = ? AND token_hash = ? AND revoked_at IS NULL`,
		database.FormatTime(time.Now().UTC()), string(security.OwnerAdmin), security.HashToken(token))
	return err
}

// Preferences reads or initializes the authenticated administrator's
// appearance settings.
func (s *Service) Preferences(ctx context.Context, adminID int64) (Preferences, error) {
	if _, err := s.store.AdminByID(ctx, adminID); err != nil {
		return Preferences{}, err
	}
	return s.store.AdminPreferences(ctx, adminID)
}

// SavePreferences validates and persists one administrator's appearance
// settings without accepting an admin id from the submitted form.
func (s *Service) SavePreferences(ctx context.Context, adminID int64, prefs Preferences) error {
	if _, err := s.store.AdminByID(ctx, adminID); err != nil {
		return err
	}
	if !validPreference(prefs.Theme, "dark", "light", "auto") ||
		!validPreference(prefs.FontSize, "small", "medium", "large") ||
		!validPreference(prefs.DateFormat, "auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY") ||
		!validPreference(prefs.TimeFormat, "auto", "12h", "24h") {
		return ErrInvalidPreferences
	}
	prefs.AdminID = adminID
	if _, err := s.store.AdminPreferences(ctx, adminID); err != nil {
		return err
	}
	return s.store.SaveAdminPreferences(ctx, prefs)
}

// NotificationPreferences returns one administrator's merged event preferences.
func (s *Service) NotificationPreferences(ctx context.Context, adminID int64, emailDefaults map[string]bool) (NotificationPreferences, error) {
	if _, err := s.store.AdminByID(ctx, adminID); err != nil {
		return NotificationPreferences{}, err
	}
	raw, err := s.store.AdminNotificationPreferences(ctx, adminID)
	if err != nil {
		return NotificationPreferences{}, err
	}
	return MergeAdminNotificationPreferences(raw, emailDefaults)
}

// SaveNotificationPreferences validates and persists one administrator's event preferences.
func (s *Service) SaveNotificationPreferences(ctx context.Context, adminID int64, prefs NotificationPreferences) error {
	if _, err := s.store.AdminByID(ctx, adminID); err != nil {
		return err
	}
	raw, err := PersistedAdminNotificationPreferences(prefs)
	if err != nil {
		return err
	}
	return s.store.SaveAdminNotificationPreferences(ctx, adminID, raw)
}

func validPreference(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

// argon2idDecoyHash is a fixed, valid Argon2id PHC string with no real
// account behind it, used to keep the login-failure timing for an
// unknown username indistinguishable from a wrong password.
const argon2idDecoyHash = "$argon2id$v=19$m=65536,t=1,p=4$MDAwMDAwMDAwMDAwMDAwMA$b25seSBhIGRlY295IGhhc2ggdmFsdWU"
