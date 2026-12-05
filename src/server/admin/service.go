package admin

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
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
// preferences. Admin accounts, sessions, and preferences live in
// users.db; the first-run setup-token hash is minted at startup into
// server.db's app_secrets table alongside the other installation
// secrets, so the service needs both handles.
type Service struct {
	store             *Store
	serverDB          *database.DB
	lockout           config.AccountLockout
	password          config.PasswordPolicy
	partialSessionTTL time.Duration
	mfaCipher         *security.Cipher
	securityEvent     func(string, map[string]any)
}

// NewService returns a Service backed by an open users.db handle (for
// admin accounts/sessions) and an open server.db handle (to read the
// first-run setup-token hash).
func NewService(usersDB, serverDB *database.DB, policies ...config.AccountLockout) *Service {
	policy := config.DefaultConfig().Server.Security.AccountLockout
	if len(policies) > 0 {
		policy = policies[0]
	}
	defaults := config.DefaultConfig()
	return &Service{store: NewStore(usersDB), serverDB: serverDB, lockout: policy, password: defaults.Server.Security.Password, partialSessionTTL: defaults.Server.Auth.PartialSessionTTL.Duration()}
}

// SetPasswordPolicy configures the shared password rules for admin accounts.
func (s *Service) SetPasswordPolicy(policy config.PasswordPolicy) { s.password = policy }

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
// policy, changes the Argon2id hash, and ends all existing browser sessions.
func (s *Service) ChangePassword(ctx context.Context, adminID int64, current, next string) error {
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
	hash, err := security.HashPassword(next)
	if err != nil {
		return err
	}
	if err := s.store.UpdateAdminPassword(ctx, adminID, hash); err != nil {
		return err
	}
	return database.RotateSecret(ctx, s.serverDB, security.SecretCSRF, security.GenerateSecret, time.Hour)
}

func (s *Service) SetSecurityEvent(record func(string, map[string]any)) {
	s.securityEvent = record
}

// NeedsSetup reports whether no Server Admin exists yet, meaning the
// first-run setup wizard must run before the admin panel accepts a
// login.
func (s *Service) NeedsSetup(ctx context.Context) (bool, error) {
	n, err := s.store.CountAdmins(ctx)
	if err != nil {
		return false, err
	}
	return n == 0, nil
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

	storedHash, _, _, err := database.GetSecret(ctx, s.serverDB, security.SecretSetupToken)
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

	return s.store.CreateAdmin(ctx, Admin{
		Username:     username,
		Email:        email,
		PasswordHash: hash,
	})
}

// ReauthenticatePrimary consumes the one-time token created by a restore and
// opens a session for the preserved Primary Admin without changing any
// account credentials or settings.
func (s *Service) ReauthenticatePrimary(ctx context.Context, token, ip, agent string) (string, Admin, error) {
	var pending string
	err := database.QueryRowContext(ctx, s.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&pending) },
		`SELECT value FROM config WHERE key = 'restore.reauth_pending'`)
	if err != nil || pending != "true" {
		return "", Admin{}, ErrInvalidSetupToken
	}
	storedHash, storedVersion, _, err := database.GetSecret(ctx, s.serverDB, security.SecretSetupToken)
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
			`UPDATE config SET value = 'false', updated_at = ?, updated_by = 'system'
			 WHERE key = 'restore.reauth_pending' AND value = 'true'`, now)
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
			now, security.SecretSetupToken, storedVersion); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO app_secrets (name, version, value, created_at) VALUES (?, ?, ?, ?)`,
			security.SecretSetupToken, storedVersion+1, security.HashToken(consumedToken), now)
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
				SoftAttempts: s.lockout.SoftLockAttempts, SoftWindow: s.lockout.SoftLockWindow.Duration(), SoftDuration: s.lockout.SoftLockDuration.Duration(),
				HardAttempts: s.lockout.HardLockAttempts, HardWindow: s.lockout.HardLockWindow.Duration(), HardDuration: s.lockout.HardLockDuration.Duration(),
				PermanentAttempts: s.lockout.PermanentLockAttempts, PermanentWindow: s.lockout.PermanentLockWindow.Duration(),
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

// openSession issues a session token and stores its hash.
func (s *Service) openSession(ctx context.Context, adminID int64, ip, agent string) (string, error) {
	token, err := security.RandomString(security.RandomLength)
	if err != nil {
		return "", err
	}

	now := time.Now().UTC().Truncate(time.Second)
	_, err = s.store.CreateSession(ctx, Session{
		AdminID:    adminID,
		Hash:       security.HashToken(token),
		IP:         ip,
		UserAgent:  agent,
		CreatedAt:  now,
		LastActive: now,
		ExpiresAt:  now.Add(SessionLifetime),
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// CurrentAdmin resolves a session token to its admin, or reports
// ErrInvalidCredentials if the token is unknown or expired.
func (s *Service) CurrentAdmin(ctx context.Context, token string) (Admin, error) {
	sess, err := s.store.SessionByHash(ctx, security.HashToken(token))
	if err != nil {
		return Admin{}, ErrInvalidCredentials
	}
	if sess.Expired(time.Now().UTC()) {
		return Admin{}, ErrInvalidCredentials
	}
	found, err := s.store.AdminByID(ctx, sess.AdminID)
	if err != nil {
		return Admin{}, ErrInvalidCredentials
	}
	if found.Disabled {
		return Admin{}, ErrAccountDisabled
	}
	_ = s.store.TouchSession(ctx, sess.Hash)
	return found, nil
}

// Logout ends one session.
func (s *Service) Logout(ctx context.Context, token string) error {
	err := s.store.DeleteSession(ctx, security.HashToken(token))
	if errors.Is(err, ErrNotFound) {
		return nil
	}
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
		!validPreference(prefs.DateFormat, "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY") ||
		!validPreference(prefs.TimeFormat, "12h", "24h") {
		return ErrInvalidPreferences
	}
	prefs.AdminID = adminID
	if _, err := s.store.AdminPreferences(ctx, adminID); err != nil {
		return err
	}
	return s.store.SaveAdminPreferences(ctx, prefs)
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
