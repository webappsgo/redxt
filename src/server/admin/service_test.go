package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// newTestService opens real server.db and users.db handles and
// converges both schemas, so the constraints under test are the ones
// the running server gets rather than an approximation of them.
func newTestService(t *testing.T) (*Service, *database.DB) {
	t.Helper()
	ctx := context.Background()

	usersDB, err := database.OpenUsers(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	t.Cleanup(func() { _ = usersDB.Close() })
	if err := database.EnsureUsersSchema(ctx, usersDB); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}

	serverDB, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if _, _, err := database.EnsureSecret(ctx, serverDB, security.SecretCSRF, security.GenerateSecret); err != nil {
		t.Fatalf("EnsureSecret(CSRF): %v", err)
	}
	if _, err := serverDB.Exec(`CREATE TABLE srv_cluster_state (
		key TEXT NOT NULL, node_id TEXT NOT NULL DEFAULT '', value TEXT NOT NULL,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (key, node_id)
	)`); err != nil {
		t.Fatalf("create cluster-state test fixture: %v", err)
	}

	return NewService(usersDB, serverDB), serverDB
}

// seedSetupToken writes a setup token hash beside the test server database.
func seedSetupToken(t *testing.T, serverDB *database.DB) string {
	t.Helper()
	token, err := security.GenerateSetupToken()
	if err != nil {
		t.Fatalf("GenerateSetupToken: %v", err)
	}
	if err := security.WriteSetupTokenHash(filepath.Join(filepath.Dir(serverDB.Path()), security.SetupTokenFilename), security.HashToken(token)); err != nil {
		t.Fatalf("WriteSetupTokenHash: %v", err)
	}
	return token
}

func TestNeedsSetup(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()

	needs, err := svc.NeedsSetup(ctx)
	if err != nil {
		t.Fatalf("NeedsSetup: %v", err)
	}
	if !needs {
		t.Fatal("NeedsSetup = false, want true before any admin exists")
	}

	token := seedSetupToken(t, serverDB)
	if _, err := svc.CompleteSetup(ctx, token, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}

	needs, err = svc.NeedsSetup(ctx)
	if err != nil {
		t.Fatalf("NeedsSetup after setup: %v", err)
	}
	if needs {
		t.Fatal("NeedsSetup = true, want false once an admin exists")
	}
	if _, err := os.Stat(svc.setupTokenPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("setup token file still exists after completion: %v", err)
	}
}

func TestCompleteSetupWrongToken(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	seedSetupToken(t, serverDB)

	_, err := svc.CompleteSetup(ctx, "not-the-real-token", "root", "root@example.test", "correct horse battery staple")
	if !errors.Is(err, ErrInvalidSetupToken) {
		t.Fatalf("CompleteSetup error = %v, want ErrInvalidSetupToken", err)
	}
}

func TestCompleteSetupRejectsReservedAdminName(t *testing.T) {
	svc, serverDB := newTestService(t)
	token := seedSetupToken(t, serverDB)
	for _, username := range []string{"administrator", "announcements"} {
		if _, err := svc.CompleteSetup(context.Background(), token, username, "admin@example.test", "correct horse battery staple"); !errors.Is(err, ErrConflict) {
			t.Errorf("CompleteSetup username %q error = %v, want ErrConflict", username, err)
		}
	}
}

func TestCompleteSetupAlreadyDone(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	token := seedSetupToken(t, serverDB)

	if _, err := svc.CompleteSetup(ctx, token, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatalf("first CompleteSetup: %v", err)
	}
	_, err := svc.CompleteSetup(ctx, token, "second", "second@example.test", "correct horse battery staple")
	if !errors.Is(err, ErrSetupComplete) {
		t.Fatalf("second CompleteSetup error = %v, want ErrSetupComplete", err)
	}
}

func TestRestoreReauthenticationPreservesPrimaryAndConsumesToken(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	initialToken := seedSetupToken(t, serverDB)
	primary, err := svc.CompleteSetup(ctx, initialToken, "site-manager", "root@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}

	restoreToken, err := security.GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.EnsureSecret(ctx, serverDB, security.SecretRestoreReauthToken, func() (string, error) {
		return security.HashToken(restoreToken), nil
	}); err != nil {
		t.Fatalf("store restore reauthentication token: %v", err)
	}
	if _, err := database.ExecContext(ctx, serverDB, database.TimeoutWrite,
		`INSERT INTO restore_reauth_state (id, pending) VALUES (1, 1)`); err != nil {
		t.Fatalf("mark restore re-authentication pending: %v", err)
	}

	sessionToken, found, err := svc.ReauthenticatePrimary(ctx, restoreToken, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("ReauthenticatePrimary: %v", err)
	}
	if found.ID != primary.ID || found.Username != primary.Username {
		t.Fatalf("reauthenticated admin = %+v, want preserved primary %+v", found, primary)
	}
	current, err := svc.CurrentAdmin(ctx, sessionToken)
	if err != nil || current.ID != primary.ID {
		t.Fatalf("CurrentAdmin after re-authentication = %+v, %v", current, err)
	}
	if _, _, err := svc.ReauthenticatePrimary(ctx, restoreToken, "127.0.0.1", "test-agent"); !errors.Is(err, ErrInvalidSetupToken) {
		t.Fatalf("reused restore token error = %v, want ErrInvalidSetupToken", err)
	}
	if _, _, err := svc.Login(ctx, "site-manager", "correct horse battery staple", "127.0.0.1", "test-agent"); err != nil {
		t.Fatalf("preserved Primary Admin credentials no longer work: %v", err)
	}
}

func TestLoginSuccessAndFailure(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	token := seedSetupToken(t, serverDB)

	if _, err := svc.CompleteSetup(ctx, token, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}

	sessionToken, found, err := svc.Login(ctx, "site-manager", "correct horse battery staple", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if sessionToken == "" {
		t.Fatal("Login: expected a non-empty session token")
	}
	if found.Username != "site-manager" {
		t.Fatalf("Login admin = %q, want %q", found.Username, "site-manager")
	}

	current, err := svc.CurrentAdmin(ctx, sessionToken)
	if err != nil {
		t.Fatalf("CurrentAdmin: %v", err)
	}
	if current.ID != found.ID {
		t.Fatalf("CurrentAdmin id = %d, want %d", current.ID, found.ID)
	}
	session, err := svc.store.SessionByHash(ctx, security.HashToken(sessionToken))
	if err != nil {
		t.Fatalf("load stored session: %v", err)
	}
	if !session.ExpiresAt.Equal(session.CreatedAt.Add(30 * 24 * time.Hour)) {
		t.Fatalf("admin session expires at %s, want 30 days after creation %s", session.ExpiresAt, session.CreatedAt)
	}

	if err := svc.Logout(ctx, sessionToken); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := svc.CurrentAdmin(ctx, sessionToken); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("CurrentAdmin after logout = %v, want ErrInvalidCredentials", err)
	}
}

func TestAdminLoginRehashesVerifiedBcryptPassword(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	setupToken := seedSetupToken(t, serverDB)
	admin, err := svc.CompleteSetup(ctx, setupToken, "site-manager", "root@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	legacyHash, err := bcrypt.GenerateFromPassword([]byte("correct horse battery staple"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword: %v", err)
	}
	if err := svc.store.UpdateAdminPassword(ctx, admin.ID, string(legacyHash), 0); err != nil {
		t.Fatalf("seed legacy password hash: %v", err)
	}
	if _, _, err := svc.Login(ctx, admin.Username, "correct horse battery staple", "127.0.0.1", "test-agent"); err != nil {
		t.Fatalf("Login with legacy bcrypt password: %v", err)
	}
	updated, err := svc.store.AdminByID(ctx, admin.ID)
	if err != nil {
		t.Fatalf("AdminByID after login: %v", err)
	}
	if strings.HasPrefix(updated.PasswordHash, "$2") {
		t.Fatal("successful login did not replace the bcrypt hash")
	}
	valid, err := security.VerifyPassword("correct horse battery staple", updated.PasswordHash)
	if err != nil || !valid {
		t.Fatalf("VerifyPassword(rehashed value) = (%v, %v), want (true, nil)", valid, err)
	}
}

func TestAdminSessionIdleTimeoutExpiresSession(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	token := seedSetupToken(t, serverDB)
	if _, err := svc.CompleteSetup(ctx, token, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	svc.SetSessionPolicy(config.Session{Admin: config.SessionScope{MaxAge: config.Duration(2 * 24 * time.Hour), IdleTimeout: config.Duration(time.Second)}})
	sessionToken, _, err := svc.Login(ctx, "site-manager", "correct horse battery staple", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	session, err := svc.store.SessionByHash(ctx, security.HashToken(sessionToken))
	if err != nil {
		t.Fatalf("load session: %v", err)
	}
	if !session.ExpiresAt.Equal(session.CreatedAt.Add(2 * 24 * time.Hour)) {
		t.Fatalf("admin session expiry = %s, want two days after creation", session.ExpiresAt)
	}
	lastActive := session.LastActive.Add(-2 * time.Second)
	if _, err := serverDB.Exec(`UPDATE admin_sessions SET last_active_at = ? WHERE session_hash = ?`, database.FormatTime(lastActive), session.Hash); err != nil {
		t.Fatalf("age session activity: %v", err)
	}
	if _, err := svc.CurrentAdminReadOnly(ctx, sessionToken); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("idle session resolution error = %v, want ErrInvalidCredentials", err)
	}
}

func TestLoginWrongPassword(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	token := seedSetupToken(t, serverDB)

	if _, err := svc.CompleteSetup(ctx, token, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}

	_, _, err := svc.Login(ctx, "site-manager", "wrong password", "127.0.0.1", "test-agent")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login wrong password error = %v, want ErrInvalidCredentials", err)
	}
}

func TestAdminLoginAppliesAndClearsAccountLockout(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	token := seedSetupToken(t, serverDB)
	if _, err := svc.CompleteSetup(ctx, token, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	svc.lockout = config.AccountLockout{
		Soft:      config.AccountLockoutTier{Attempts: 1, Duration: config.Duration(time.Minute)},
		Hard:      config.AccountLockoutTier{Attempts: 2, Duration: config.Duration(time.Hour)},
		Permanent: config.PermanentAccountLockout{Attempts: 3},
	}
	var eventName string
	var eventDetails map[string]any
	svc.SetSecurityEvent(func(event string, details map[string]any) {
		eventName, eventDetails = event, details
	})
	if _, _, err := svc.Login(ctx, "site-manager", "wrong password", "127.0.0.1", "test-agent"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("first failed login = %v, want ErrInvalidCredentials", err)
	}
	if eventName != "security.account_soft_locked" || eventDetails["attempts"] != 1 || eventDetails["duration"] != "1m0s" {
		t.Fatalf("lockout event = %q %+v", eventName, eventDetails)
	}
	if id, ok := eventDetails["account_id"].(string); !ok || id == "" || id == "1" {
		t.Fatalf("lockout event account id is not masked: %#v", eventDetails["account_id"])
	}
	if _, _, err := svc.Login(ctx, "site-manager", "correct horse battery staple", "127.0.0.1", "test-agent"); !errors.Is(err, ErrAccountLocked) {
		t.Fatalf("login during lock = %v, want ErrAccountLocked", err)
	}
	admin, err := svc.store.AdminByUsername(ctx, "site-manager")
	if err != nil {
		t.Fatalf("AdminByUsername: %v", err)
	}
	if err := serverstore.New(svc.store.db).UnlockAccount(ctx, serverstore.AccountAdmin, admin.ID, time.Now().UTC()); err != nil {
		t.Fatalf("unlock admin: %v", err)
	}
	if _, _, err := svc.Login(ctx, "site-manager", "correct horse battery staple", "127.0.0.1", "test-agent"); err != nil {
		t.Fatalf("login after unlock: %v", err)
	}
}

func TestAdminLoginAllowlistedIPDoesNotAccumulateFailures(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	setupToken := seedSetupToken(t, serverDB)
	if _, err := svc.CompleteSetup(ctx, setupToken, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	svc.lockout = config.AccountLockout{
		Soft:      config.AccountLockoutTier{Attempts: 1, Duration: config.Duration(time.Minute)},
		Hard:      config.AccountLockoutTier{Attempts: 2, Duration: config.Duration(time.Hour)},
		Permanent: config.PermanentAccountLockout{Attempts: 3},
	}
	var loginErr error
	allowlisted := middleware.Allowlist(middleware.AllowlistOptions{
		Enabled:  true,
		ClientIP: func(*http.Request) string { return "192.0.2.10" },
		Contains: func(ip string) bool { return ip == "192.0.2.10" },
	})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _, loginErr = svc.Login(r.Context(), "site-manager", "wrong password", "192.0.2.10", "test-agent")
	}))
	allowlisted.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/login", nil))
	if !errors.Is(loginErr, ErrInvalidCredentials) {
		t.Fatalf("allowlisted wrong password error = %v, want ErrInvalidCredentials", loginErr)
	}
	account, err := svc.store.AdminByUsername(ctx, "site-manager")
	if err != nil {
		t.Fatalf("AdminByUsername: %v", err)
	}
	if account.FailedLogins != 0 || account.PermanentlyLocked || !account.LockedUntil.IsZero() {
		t.Fatalf("allowlisted failure accumulated lockout state: %+v", account)
	}
	if _, _, err := svc.Login(ctx, "site-manager", "correct horse battery staple", "127.0.0.1", "test-agent"); err != nil {
		t.Fatalf("login after allowlisted failure: %v", err)
	}
}

func TestLoginUnknownUsername(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	_, _, err := svc.Login(ctx, "nobody", "irrelevant", "127.0.0.1", "test-agent")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login unknown username error = %v, want ErrInvalidCredentials", err)
	}
}

func TestChangePasswordEnforcesAndStoresPerAdminHistory(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	initialHash, err := security.HashPassword("Original admin password")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := svc.store.CreateAdmin(ctx, Admin{Username: "history-admin", PasswordHash: initialHash})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	svc.SetPasswordPolicy(config.PasswordPolicy{MinLength: 8, HistoryCount: 2})
	if admin.PasswordChangedAt.IsZero() {
		t.Fatal("new admin password has no password_changed_at timestamp")
	}
	if _, err := svc.store.db.ExecContext(ctx, `UPDATE admins SET password_changed_at = ? WHERE id = ?`,
		database.FormatTime(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)), admin.ID); err != nil {
		t.Fatalf("age admin password fixture: %v", err)
	}
	admin, err = svc.store.AdminByID(ctx, admin.ID)
	if err != nil {
		t.Fatalf("read aged admin fixture: %v", err)
	}
	if _, _, err := database.EnsureSecret(ctx, svc.serverDB, security.SecretCSRF, security.GenerateSecret); err != nil {
		t.Fatalf("initialize CSRF secret: %v", err)
	}
	if err := svc.ChangePassword(ctx, admin.ID, "Original admin password", "Second admin password"); err != nil {
		t.Fatalf("first password change: %v", err)
	}
	if err := svc.ChangePassword(ctx, admin.ID, "Second admin password", "Original admin password"); !errors.Is(err, user.ErrPasswordRecentlyUsed) {
		t.Fatalf("password reuse error = %v, want ErrPasswordRecentlyUsed", err)
	}
	history, err := svc.store.PasswordHistory(ctx, admin.ID, 2)
	if err != nil {
		t.Fatalf("read admin password history: %v", err)
	}
	if len(history) != 1 {
		t.Fatalf("admin password history has %d rows, want one", len(history))
	}
	updated, err := svc.store.AdminByID(ctx, admin.ID)
	if err != nil {
		t.Fatalf("read changed admin: %v", err)
	}
	if updated.PasswordChangedAt.IsZero() || !updated.PasswordChangedAt.After(admin.PasswordChangedAt) {
		t.Fatalf("password_changed_at = %v, want a timestamp after %v", updated.PasswordChangedAt, admin.PasswordChangedAt)
	}
}

func TestExpiredAdminPasswordRequiresChangeAndRotatesSession(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	oldHash, err := security.HashPassword("Original admin password")
	if err != nil {
		t.Fatal(err)
	}
	account, err := svc.store.CreateAdmin(ctx, Admin{Username: "expired-admin", PasswordHash: oldHash})
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if _, err := svc.store.db.ExecContext(ctx, `UPDATE admins SET password_changed_at = ? WHERE id = ?`,
		database.FormatTime(time.Now().UTC().AddDate(0, 0, -2)), account.ID); err != nil {
		t.Fatalf("age admin password: %v", err)
	}
	svc.SetPasswordPolicy(config.PasswordPolicy{MinLength: 8, MaxAgeDays: 1, HistoryCount: 1})
	oldSession, loggedIn, err := svc.Login(ctx, account.Username, "Original admin password", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("login with expired password: %v", err)
	}
	if !loggedIn.MustChangePassword {
		t.Fatal("login did not report the forced password-change state")
	}
	account, err = svc.store.AdminByID(ctx, account.ID)
	if err != nil {
		t.Fatalf("reload account: %v", err)
	}
	if !account.MustChangePassword {
		t.Fatal("expired password did not persist must_change_password")
	}
	newSession, err := svc.CompleteRequiredPasswordChange(ctx, account.ID, "Replacement admin password", true, "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("complete forced password change: %v", err)
	}
	if newSession == "" || newSession == oldSession {
		t.Fatal("forced password change did not rotate the browser session")
	}
	if _, err := svc.CurrentAdmin(ctx, oldSession); err == nil {
		t.Fatal("old browser session remained valid after password change")
	}
	changed, err := svc.CurrentAdmin(ctx, newSession)
	if err != nil {
		t.Fatalf("resolve replacement session: %v", err)
	}
	if changed.MustChangePassword || !changed.PasswordChangedAt.After(account.PasswordChangedAt) {
		t.Fatalf("password lifecycle state not updated: must_change=%t changed_at=%v", changed.MustChangePassword, changed.PasswordChangedAt)
	}
	valid, err := security.VerifyPassword("Replacement admin password", changed.PasswordHash)
	if err != nil || !valid {
		t.Fatal("replacement password hash was not stored")
	}
}
