package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
	serverstore "github.com/webappsgo/redxt/src/server/store"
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

	return NewService(usersDB, serverDB), serverDB
}

// seedSetupToken mints a setup token and stores its hash in server.db
// the same way startup.go's ensureSetupToken does, returning the
// plaintext token for the test to submit.
func seedSetupToken(t *testing.T, serverDB *database.DB) string {
	t.Helper()
	token, err := security.GenerateSetupToken()
	if err != nil {
		t.Fatalf("GenerateSetupToken: %v", err)
	}
	_, _, err = database.EnsureSecret(context.Background(), serverDB, security.SecretSetupToken, func() (string, error) {
		return security.HashToken(token), nil
	})
	if err != nil {
		t.Fatalf("EnsureSecret: %v", err)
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
	if err := database.RotateSecret(ctx, serverDB, security.SecretSetupToken, func() (string, error) {
		return security.HashToken(restoreToken), nil
	}, 0); err != nil {
		t.Fatalf("rotate restore setup token: %v", err)
	}
	if _, err := database.ExecContext(ctx, serverDB, database.TimeoutWrite,
		`INSERT INTO config (key, value, type) VALUES ('restore.reauth_pending', 'true', 'boolean')`); err != nil {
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
		SoftLockAttempts: 1, SoftLockWindow: config.Duration(time.Minute), SoftLockDuration: config.Duration(time.Minute),
		HardLockAttempts: 2, HardLockWindow: config.Duration(time.Hour), HardLockDuration: config.Duration(time.Hour),
		PermanentLockAttempts: 3, PermanentLockWindow: config.Duration(24 * time.Hour),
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
		SoftLockAttempts: 1, SoftLockWindow: config.Duration(time.Minute), SoftLockDuration: config.Duration(time.Minute),
		HardLockAttempts: 2, HardLockWindow: config.Duration(time.Hour), HardLockDuration: config.Duration(time.Hour),
		PermanentLockAttempts: 3, PermanentLockWindow: config.Duration(24 * time.Hour),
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
