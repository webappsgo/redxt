package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/admin"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/service"
)

// newTestServerWithAdmin builds the same mounted Regular User surface as
// newTestServer, plus a real admin.Service wired into the shared login
// form the way startup/users.go wires it, so PART 17's "the shared
// /server/auth/login form also signs an admin in" fallback runs against
// real databases rather than a stub.
func newTestServerWithAdmin(t *testing.T) (*testServer, *admin.Service, string) {
	t.Helper()

	usersDB, err := database.OpenUsers(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	t.Cleanup(func() { _ = usersDB.Close() })
	if err = database.EnsureUsersSchema(context.Background(), usersDB); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}

	serverDB, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	if err = database.EnsureServerSchema(context.Background(), serverDB); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if _, _, err = database.EnsureSecret(context.Background(), serverDB, security.SecretCSRF, security.GenerateSecret); err != nil {
		t.Fatalf("EnsureSecret(CSRF): %v", err)
	}

	setupToken, err := security.GenerateSetupToken()
	if err != nil {
		t.Fatalf("GenerateSetupToken: %v", err)
	}
	if err := security.WriteSetupTokenHash(filepath.Join(filepath.Dir(serverDB.Path()), security.SetupTokenFilename), security.HashToken(setupToken)); err != nil {
		t.Fatalf("WriteSetupTokenHash: %v", err)
	}

	adminSvc := admin.NewService(usersDB, serverDB)
	if _, err = adminSvc.CompleteSetup(context.Background(), setupToken, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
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

	cfg := config.DefaultConfig()
	cfg.Server.Users.Enabled = true
	cfg.Server.Users.Registration.Mode = "open"
	cfg.Server.Users.Registration.RequireEmailVerification = false

	svc, err := service.New(service.Options{Store: store.New(usersDB), ServerDB: serverDB, Config: cfg, Cipher: cipher})
	if err != nil {
		t.Fatalf("service.New: %v", err)
	}
	pages, err := template.New()
	if err != nil {
		t.Fatalf("template.New: %v", err)
	}
	h, err := New(Options{Service: svc, Config: cfg, Templates: pages, AdminService: adminSvc})
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}

	mux := http.NewServeMux()
	for _, prefix := range h.WebPrefixes() {
		mux.Handle(prefix, h.Web())
	}
	for _, prefix := range h.APIPrefixes() {
		mux.Handle(prefix, h.API())
	}

	verifier := NewVerifier(svc, h.SessionCookieName())
	verifier.SetAdminService(adminSvc)
	auth := middleware.Auth(middleware.AuthOptions{
		Verifier:           verifier,
		SessionCookieNames: []string{h.SessionCookieName()},
		IsPublicPath:       h.IsPublicPath,
	})

	ts := &testServer{handler: h, svc: svc, db: usersDB, serverDB: serverDB, mux: auth(mux), base: cfg.APIBasePath()}
	return ts, adminSvc, cfg.AdminBasePath()
}

func TestExpiredAdminPasswordUsesSharedForcedChangeFlow(t *testing.T) {
	ts, adminSvc, adminBase := newTestServerWithAdmin(t)
	if _, err := ts.db.ExecContext(context.Background(), `UPDATE admins SET password_changed_at = ? WHERE username = ?`,
		database.FormatTime(time.Now().UTC().AddDate(0, 0, -2)), "site-manager"); err != nil {
		t.Fatalf("age admin password: %v", err)
	}
	adminSvc.SetPasswordPolicy(config.PasswordPolicy{MinLength: 8, MaxAgeDays: 1, HistoryCount: 1})
	login := ts.do(t, http.MethodPost, "/server/auth/login", url.Values{
		"identifier": {"site-manager"}, "password": {"correct horse battery staple"},
	}, &http.Cookie{Name: middleware.DefaultCSRFCookie, Value: "login-csrf-token"})
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != "/server/auth/password/change-required" {
		t.Fatalf("expired admin login: status=%d location=%q body=%s", login.Code, login.Header().Get("Location"), login.Body.String())
	}
	var session *http.Cookie
	for _, cookie := range login.Result().Cookies() {
		if cookie.Name == admin.SessionCookieName(ts.handler.config) {
			session = cookie
		}
	}
	if session == nil || session.Value == "" {
		t.Fatal("expired admin login did not issue a restricted session")
	}
	page := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/auth/password/change-required", nil)
	pageRequest.AddCookie(session)
	ts.mux.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="new_password"`) {
		t.Fatalf("required password form: status=%d body=%s", page.Code, page.Body.String())
	}
	changed := ts.do(t, http.MethodPost, "/server/auth/password/change-required", url.Values{"new_password": {"New secure admin password"}}, session)
	if changed.Code != http.StatusSeeOther || changed.Header().Get("Location") != adminBase+"/" {
		t.Fatalf("forced password change: status=%d location=%q body=%s", changed.Code, changed.Header().Get("Location"), changed.Body.String())
	}
	var replacement *http.Cookie
	for _, cookie := range changed.Result().Cookies() {
		if cookie.Name == admin.SessionCookieName(ts.handler.config) {
			replacement = cookie
		}
	}
	if replacement == nil || replacement.Value == "" || replacement.Value == session.Value {
		t.Fatal("forced password change did not rotate the admin session")
	}
	updated, err := adminSvc.CurrentAdmin(context.Background(), replacement.Value)
	if err != nil || updated.MustChangePassword {
		t.Fatalf("replacement admin session account: must_change=%t err=%v", updated.MustChangePassword, err)
	}
}

func TestExpiredAdminAPITokenIsRestrictedUntilPasswordChange(t *testing.T) {
	ts, adminSvc, _ := newTestServerWithAdmin(t)
	if _, err := ts.db.ExecContext(context.Background(), `UPDATE admins SET password_changed_at = ? WHERE username = ?`,
		database.FormatTime(time.Now().UTC().AddDate(0, 0, -2)), "site-manager"); err != nil {
		t.Fatalf("age admin password: %v", err)
	}
	adminSvc.SetPasswordPolicy(config.PasswordPolicy{MinLength: 8, MaxAgeDays: 1, HistoryCount: 1})
	token, account, requires2FA, err := adminSvc.LoginAPI(context.Background(), "site-manager", "correct horse battery staple", "127.0.0.1", "test-agent")
	if err != nil || requires2FA || !account.MustChangePassword {
		t.Fatalf("admin API login: requires_2fa=%t must_change=%t err=%v", requires2FA, account.MustChangePassword, err)
	}
	blocked := httptest.NewRequest(http.MethodGet, ts.base+"/server/auth/check", nil)
	blocked.Header.Set("Authorization", "Bearer "+token)
	blockedResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(blockedResponse, blocked)
	if blockedResponse.Code != http.StatusForbidden {
		t.Fatalf("restricted admin API request = %d, want %d: %s", blockedResponse.Code, http.StatusForbidden, blockedResponse.Body.String())
	}
	change := httptest.NewRequest(http.MethodPost, ts.base+"/server/auth/password/change-required", strings.NewReader(`{"new_password":"Replacement admin password"}`))
	change.Header.Set("Authorization", "Bearer "+token)
	change.Header.Set("Content-Type", "application/json")
	changeResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(changeResponse, change)
	if changeResponse.Code != http.StatusOK || !strings.Contains(changeResponse.Body.String(), `"changed": true`) {
		t.Fatalf("restricted admin password change = %d: %s", changeResponse.Code, changeResponse.Body.String())
	}
	verifier := NewVerifier(ts.svc, ts.handler.SessionCookieName())
	verifier.SetAdminService(adminSvc)
	identity, ok := verifier.VerifyToken(context.Background(), token, "test")
	if !ok || identity.MustChangePassword {
		t.Fatalf("admin token state after password change: valid=%t must_change=%t", ok, identity.MustChangePassword)
	}
	logout := httptest.NewRequest(http.MethodPost, ts.base+"/server/auth/logout", nil)
	logout.Header.Set("Authorization", "Bearer "+token)
	logoutResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(logoutResponse, logout)
	if logoutResponse.Code != http.StatusOK {
		t.Fatalf("admin bearer logout = %d: %s", logoutResponse.Code, logoutResponse.Body.String())
	}
	if _, ok := verifier.VerifyToken(context.Background(), token, "test"); ok {
		t.Fatal("admin bearer token remained valid after shared logout")
	}
}

// TestSharedLoginSignsInAnAdmin covers the PART 17 isolation rule from
// the other side: the shared login form, with no admin-specific field or
// hint, must still recognize an admin's credentials and land them on the
// admin panel rather than /users/account.
func TestSharedLoginSignsInAnAdmin(t *testing.T) {
	ts, adminSvc, adminBase := newTestServerWithAdmin(t)
	page := ts.do(t, http.MethodGet, "/server/auth/login", nil)
	var csrfCookie *http.Cookie
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == middleware.DefaultCSRFCookie {
			csrfCookie = cookie
			break
		}
	}
	if csrfCookie == nil || csrfCookie.Value == "" {
		t.Fatal("login form did not issue a CSRF cookie")
	}

	rec := ts.do(t, http.MethodPost, "/server/auth/login", url.Values{
		"identifier": {"site-manager"},
		"password":   {"correct horse battery staple"},
		"csrf_token": {csrfCookie.Value},
	}, csrfCookie)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("admin login: status = %d, want %d (%s)", rec.Code, http.StatusSeeOther, rec.Body.String())
	}
	if got, want := rec.Header().Get("Location"), adminBase+"/"; got != want {
		t.Fatalf("admin login: Location = %q, want %q", got, want)
	}

	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == admin.SessionCookieName(ts.handler.config) {
			sessionCookie = c
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatal("admin login: no admin session cookie issued")
	}
	if _, err := adminSvc.CurrentAdmin(context.Background(), sessionCookie.Value); err != nil {
		t.Fatalf("CurrentAdmin: %v", err)
	}

	// The Regular User session cookie is a separate name; the shared
	// form must not also sign the visitor in as a Regular User just
	// because an admin account with the same login route exists.
	for _, c := range rec.Result().Cookies() {
		if c.Name == ts.handler.SessionCookieName() && c.Value != "" {
			t.Fatalf("admin login: unexpected regular-user session cookie %q", c.Name)
		}
	}
}

func TestAdminAPILoginRequiresAnAllowedFactorWhenPolicyIsEnabled(t *testing.T) {
	ts, _, _ := newTestServerWithAdmin(t)
	ts.handler.config.Server.Security.MFA.Enabled = true
	request := httptest.NewRequest(http.MethodPost, ts.base+"/server/auth/login", strings.NewReader(`{"identifier":"site-manager","password":"correct horse battery staple"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("password-only admin API login = %d, want %d: %s", response.Code, http.StatusForbidden, response.Body.String())
	}
	if strings.Contains(response.Body.String(), `"token"`) || strings.Contains(response.Body.String(), `"partial_token"`) {
		t.Fatalf("MFA policy rejection returned a login credential: %s", response.Body.String())
	}
}

// TestSharedLoginRejectsWrongAdminPassword confirms the fallback never
// masks a genuine failure as success, and that a caller who is neither a
// known Regular User nor a known admin sees the same rejected form
// either way, per PART 17's "no admin-specific hint" rule.
func TestSharedLoginRejectsWrongAdminPassword(t *testing.T) {
	ts, _, _ := newTestServerWithAdmin(t)

	rec := ts.do(t, http.MethodPost, "/server/auth/login", url.Values{
		"identifier": {"site-manager"},
		"password":   {"wrong password"},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong admin password: status = %d, want %d (%s)", rec.Code, http.StatusUnauthorized, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if (c.Name == ts.handler.SessionCookieName() || c.Name == admin.SessionCookieName(ts.handler.config)) && c.Value != "" {
			t.Fatalf("wrong admin password: unexpected session cookie %q", c.Name)
		}
	}
}

func TestSharedLoginReportsLockedAdmin(t *testing.T) {
	ts, adminSvc, _ := newTestServerWithAdmin(t)
	for attempt := 1; attempt <= 5; attempt++ {
		if _, _, err := adminSvc.Login(context.Background(), "site-manager", "wrong password", "127.0.0.1", "test-agent"); err == nil {
			t.Fatalf("wrong admin password attempt %d unexpectedly succeeded", attempt)
		}
	}
	rec := ts.do(t, http.MethodPost, "/server/auth/login", url.Values{
		"identifier": {"site-manager"},
		"password":   {"correct horse battery staple"},
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(strings.ToLower(rec.Body.String()), "too many attempts") || !strings.Contains(rec.Body.String(), "15 minutes") {
		t.Fatalf("locked admin login: status = %d, body = %s", rec.Code, rec.Body.String())
	}
}
