package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
	"github.com/webappsgo/redxt/src/service"
)

// testServer is a handler mounted the way the router mounts it, with the
// authentication stage in front of it. Exercising the mounted tree is the
// point: a handler that works in isolation but is unreachable over HTTP
// is not wired in, and only a routed request proves otherwise.
type testServer struct {
	handler  *Handler
	svc      *service.Service
	db       *database.DB
	serverDB *database.DB
	mux      http.Handler
	base     string
}

// newTestServer builds a running Regular User surface over a real
// database, so nothing below the handler is stubbed out.
func newTestServer(t *testing.T) *testServer {
	t.Helper()

	db, err := database.OpenUsers(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenUsers: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err = database.EnsureUsersSchema(context.Background(), db); err != nil {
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
	if _, _, err := database.EnsureSecret(context.Background(), serverDB, security.SecretCSRF, security.GenerateSecret); err != nil {
		t.Fatalf("EnsureSecret(CSRF): %v", err)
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
	cfg.Server.Orgs.Enabled = true
	cfg.Server.Orgs.Creation.Mode = "open"

	svc, err := service.New(service.Options{Store: store.New(db), ServerDB: serverDB, Config: cfg, Cipher: cipher, DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("service.New: %v", err)
	}
	pages, err := template.New()
	if err != nil {
		t.Fatalf("template.New: %v", err)
	}
	h, err := New(Options{
		Service: svc, Config: cfg, Templates: pages,
		ResolveOrigin: func(*http.Request) (string, string) { return "https", "https://example.test" },
		SecurityID: func(context.Context, string, time.Time) (string, int64, bool, error) {
			return "sec_0123456789abcdef", time.Now().Add(time.Hour).Unix(), true, nil
		},
	})
	if err != nil {
		t.Fatalf("handler.New: %v", err)
	}

	mux := http.NewServeMux()
	for _, prefix := range h.WebPrefixes() {
		mux.Handle(prefix, h.Web())
	}
	mux.Handle("GET /{$}", h.Index())
	mux.Handle("/server/security", h.SecurityWeb())
	mux.Handle("/server/security/", h.SecurityWeb())
	mux.Handle("/server/contact", h.SecurityWeb())
	mux.Handle("/server/contact/", h.SecurityWeb())
	for _, prefix := range h.APIPrefixes() {
		mux.Handle(prefix, h.API())
	}
	mux.Handle(h.apiBase()+"/server/mcp", h.MCP())
	mux.Handle("/api/mcp", h.MCP())
	mux.Handle("/mcp", h.MCP())
	apiClient := mux
	var testMux http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, cfg.APIBasePath()+"/") && r.Header.Get("Accept") == "" &&
			!strings.HasSuffix(r.URL.Path, ".txt") && !strings.Contains(strings.ToLower(r.UserAgent()), "curl/") &&
			!strings.Contains(strings.ToLower(r.UserAgent()), "wget/") && !strings.Contains(strings.ToLower(r.UserAgent()), "httpie/") {
			request := r.Clone(r.Context())
			request.Header.Set("Accept", "application/json")
			r = request
		}
		apiClient.ServeHTTP(w, r)
	})

	auth := middleware.Auth(middleware.AuthOptions{
		Verifier:           NewVerifier(svc, h.SessionCookieName()),
		SessionCookieNames: []string{h.SessionCookieName()},
		IsPublicPath:       h.IsPublicPath,
	})

	return &testServer{handler: h, svc: svc, db: db, serverDB: serverDB, mux: auth(testMux), base: cfg.APIBasePath()}
}

// do performs one request against the mounted tree.
func (ts *testServer) do(t *testing.T, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()

	var req *http.Request
	if form == nil {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if path != ts.base && !strings.HasPrefix(path, ts.base+"/") {
		req.Header.Set("Accept", "text/html")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}

	rec := httptest.NewRecorder()
	ts.mux.ServeHTTP(rec, req)
	return rec
}

func TestLocaleCatalogIsNotServedAsJSONRoute(t *testing.T) {
	ts := newTestServer(t)
	response := ts.do(t, http.MethodGet, "/locales/en.json", nil)
	if response.Code != http.StatusNotFound {
		t.Fatalf("locale catalog route status = %d, want %d", response.Code, http.StatusNotFound)
	}
}

// register creates an account through the mounted registration route.
func (ts *testServer) register(t *testing.T, username, email, password string) {
	t.Helper()

	rec := ts.do(t, http.MethodPost, "/server/auth/register", url.Values{
		"username": {username},
		"email":    {email},
		"password": {password},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("register %s: status = %d, want %d (%s)", username, rec.Code, http.StatusSeeOther, rec.Body.String())
	}
}

// login signs in and returns the session cookie.
func (ts *testServer) login(t *testing.T, identifier, password string) *http.Cookie {
	t.Helper()

	rec := ts.do(t, http.MethodPost, "/server/auth/login", url.Values{
		"identifier": {identifier},
		"password":   {password},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login %s: status = %d, want %d (%s)", identifier, rec.Code, http.StatusSeeOther, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == ts.handler.SessionCookieName() && c.Value != "" {
			return c
		}
	}
	t.Fatalf("login %s: no session cookie issued", identifier)
	return nil
}

// account registers and signs in one user in a single step.
func (ts *testServer) account(t *testing.T, username string) *http.Cookie {
	t.Helper()

	const password = "Correct-Horse9-Battery"
	ts.register(t, username, username+"@example.test", password)
	return ts.login(t, username, password)
}

func TestRequiredPasswordChangeWebAndAPIRoutes(t *testing.T) {
	t.Run("web form rotates the session", func(t *testing.T) {
		ts := newTestServer(t)
		cookie := ts.account(t, "requiredweb")
		var userID int64
		if err := ts.db.QueryRow(`SELECT id FROM users WHERE username = ?`, "requiredweb").Scan(&userID); err != nil {
			t.Fatalf("read account id: %v", err)
		}
		if _, err := ts.db.Exec(`UPDATE users SET must_change_pw = 1 WHERE id = ?`, userID); err != nil {
			t.Fatalf("set forced-change state: %v", err)
		}

		page := ts.do(t, http.MethodGet, "/server/auth/password/change-required", nil, cookie)
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="new_password"`) || strings.Contains(page.Body.String(), "current_password") {
			t.Fatalf("forced-change page status/body = %d/%s", page.Code, page.Body.String())
		}
		updated := ts.do(t, http.MethodPost, "/server/auth/password/change-required", url.Values{"new_password": {"New-Password-93"}}, cookie)
		if updated.Code != http.StatusSeeOther || updated.Header().Get("Location") != "/users" {
			t.Fatalf("forced-change submit status/location = %d/%q, body %s", updated.Code, updated.Header().Get("Location"), updated.Body.String())
		}
		var replacement *http.Cookie
		for _, candidate := range updated.Result().Cookies() {
			if candidate.Name == cookie.Name && candidate.Value != "" {
				replacement = candidate
			}
		}
		if replacement == nil || replacement.Value == cookie.Value {
			t.Fatal("forced-change form did not rotate the browser session")
		}
		if _, _, err := ts.svc.ResolveSession(context.Background(), cookie.Value); err == nil {
			t.Fatal("old browser session still resolves after forced password change")
		}
	})

	t.Run("API response preserves the caller credential", func(t *testing.T) {
		ts := newTestServer(t)
		ts.account(t, "requiredapi")
		var userID int64
		if err := ts.db.QueryRow(`SELECT id FROM users WHERE username = ?`, "requiredapi").Scan(&userID); err != nil {
			t.Fatalf("read account id: %v", err)
		}
		if _, err := ts.db.Exec(`UPDATE users SET must_change_pw = 1 WHERE id = ?`, userID); err != nil {
			t.Fatalf("set forced-change state: %v", err)
		}
		issued, err := ts.svc.IssueLoginToken(context.Background(), userID)
		if err != nil {
			t.Fatalf("issue API login token: %v", err)
		}
		request := httptest.NewRequest(http.MethodPost, ts.base+"/server/auth/password/change-required", strings.NewReader(`{"new_password":"New-Password-93"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+issued.Secret)
		response := httptest.NewRecorder()
		ts.mux.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"changed": true`) {
			t.Fatalf("API forced-change status/body = %d/%s", response.Code, response.Body.String())
		}
		if _, err := ts.svc.AuthenticateToken(context.Background(), issued.Secret); err != nil {
			t.Fatalf("API password change invalidated its existing token: %v", err)
		}
	})
}

// TestWebPagesAreReachableWithoutCredentials covers the no-JS entry
// points PART 16 requires to work before anything else does.
func TestWebPagesAreReachableWithoutCredentials(t *testing.T) {
	ts := newTestServer(t)

	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "sign in", path: "/server/auth/login", want: `name="identifier"`},
		{name: "register", path: "/server/auth/register", want: `name="username"`},
		{name: "forgot password", path: "/server/auth/password/forgot", want: `method="post"`},
		{name: "reset password", path: "/server/auth/password/reset", want: `name="password"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := ts.do(t, http.MethodGet, tt.path, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			body := rec.Body.String()
			if !strings.Contains(body, tt.want) {
				t.Errorf("body does not contain %q", tt.want)
			}
			expectedScripts := 1
			if tt.name == "sign in" {
				expectedScripts = 2
				if !strings.Contains(body, `<script src="/server/auth/primary-passkey.js" defer></script>`) {
					t.Errorf("sign-in page is missing its external passkey enhancement script")
				}
			}
			if strings.Count(body, "<script") != expectedScripts || !strings.Contains(body, `<script src="/static/js/app.js?v=`) {
				t.Errorf("page loaded %d scripts, want %d including the external PWA enhancement", strings.Count(body, "<script"), expectedScripts)
			}
		})
	}
}

func TestLoginPageJSONMatchesItsAPIFormDescriptor(t *testing.T) {
	ts := newTestServer(t)
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/auth/login", nil)
	pageRequest.Header.Set("Accept", "application/json")
	page := httptest.NewRecorder()
	ts.mux.ServeHTTP(page, pageRequest)

	apiRequest := httptest.NewRequest(http.MethodGet, ts.base+"/server/auth/login", nil)
	apiRequest.Header.Set("Accept", "application/json")
	api := httptest.NewRecorder()
	ts.mux.ServeHTTP(api, apiRequest)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("login page JSON = %d %q, API form descriptor = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestRegistrationPageJSONMatchesItsAPIFormDescriptor(t *testing.T) {
	ts := newTestServer(t)
	for _, path := range []string{
		"/server/auth/register",
		"/server/auth/invite/user/invite-code",
	} {
		pageRequest := httptest.NewRequest(http.MethodGet, path, nil)
		pageRequest.Header.Set("Accept", "application/json")
		page := httptest.NewRecorder()
		ts.mux.ServeHTTP(page, pageRequest)

		apiRequest := httptest.NewRequest(http.MethodGet, ts.base+path, nil)
		apiRequest.Header.Set("Accept", "application/json")
		api := httptest.NewRecorder()
		ts.mux.ServeHTTP(api, apiRequest)
		if page.Code != api.Code || page.Body.String() != api.Body.String() {
			t.Errorf("registration page JSON %s = %d %q, API form descriptor = %d %q", path, page.Code, page.Body.String(), api.Code, api.Body.String())
		}
	}
}

func TestPasswordRecoveryPageJSONMatchesItsAPIFormDescriptor(t *testing.T) {
	ts := newTestServer(t)
	for _, path := range []string{
		"/server/auth/password/forgot",
		"/server/auth/password/reset?token=reset-token-value",
	} {
		pageRequest := httptest.NewRequest(http.MethodGet, path, nil)
		pageRequest.Header.Set("Accept", "application/json")
		page := httptest.NewRecorder()
		ts.mux.ServeHTTP(page, pageRequest)

		apiRequest := httptest.NewRequest(http.MethodGet, ts.base+path, nil)
		apiRequest.Header.Set("Accept", "application/json")
		api := httptest.NewRecorder()
		ts.mux.ServeHTTP(api, apiRequest)
		if page.Code != api.Code || page.Body.String() != api.Body.String() {
			t.Errorf("password recovery page JSON %s = %d %q, API form descriptor = %d %q", path, page.Code, page.Body.String(), api.Code, api.Body.String())
		}
	}
}

func TestTwoFactorPageJSONMatchesItsAPI(t *testing.T) {
	ts := newTestServer(t)
	body := `{"partial_token":"invalid-partial-token","code":"123456"}`
	page := ts.doJSON(t, http.MethodPost, "/server/auth/2fa", body)
	api := ts.doJSON(t, http.MethodPost, ts.base+"/server/auth/2fa", body)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("2FA page JSON = %d %q, API = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestLoginRecoveryPageJSONMatchesItsAPI(t *testing.T) {
	ts := newTestServer(t)
	body := `{"partial_token":"invalid-partial-token","recovery_key":"invalid-recovery-key"}`
	page := ts.doJSON(t, http.MethodPost, "/server/auth/recovery/use", body)
	api := ts.doJSON(t, http.MethodPost, ts.base+"/server/auth/recovery/use", body)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("recovery page JSON = %d %q, API = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestLogoutPageJSONMatchesItsAPI(t *testing.T) {
	ts := newTestServer(t)
	page := ts.doJSON(t, http.MethodPost, "/server/auth/logout", `{}`)
	api := ts.doJSON(t, http.MethodPost, ts.base+"/server/auth/logout", `{}`)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("logout page JSON = %d %q, API = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestPasswordChangePageJSONMatchesItsAPI(t *testing.T) {
	ts := newTestServer(t)
	body := `{"current_password":"invalid","new_password":"Valid-Password-93"}`
	page := ts.doJSON(t, http.MethodPost, "/users/security/password", body)
	api := ts.doJSON(t, http.MethodPost, ts.base+"/users/security/password", body)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("password change page JSON = %d %q, API = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestRequiredPasswordPageJSONMatchesItsAPI(t *testing.T) {
	ts := newTestServer(t)
	body := `{"new_password":"Valid-Password-93"}`
	page := ts.doJSON(t, http.MethodPost, "/server/auth/password/change-required", body)
	api := ts.doJSON(t, http.MethodPost, ts.base+"/server/auth/password/change-required", body)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("required password page JSON = %d %q, API = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestPublicAuthActionsJSONMatchTheirAPIs(t *testing.T) {
	ts := newTestServer(t)
	tests := []struct {
		path string
		body string
	}{
		{path: "/server/auth/register", body: `{}`},
		{path: "/server/auth/password/forgot", body: `{"identifier":"missing@example.test"}`},
		{path: "/server/auth/password/reset", body: `{"token":"invalid-reset-token","password":"Valid-Password-93"}`},
	}
	for _, test := range tests {
		page := ts.doJSON(t, http.MethodPost, test.path, test.body)
		api := ts.doJSON(t, http.MethodPost, ts.base+test.path, test.body)
		if page.Code != api.Code || page.Body.String() != api.Body.String() {
			t.Errorf("auth page JSON %s = %d %q, API = %d %q", test.path, page.Code, page.Body.String(), api.Code, api.Body.String())
		}
	}
}

func TestLoginActionJSONMatchesItsAPI(t *testing.T) {
	ts := newTestServer(t)
	body := `{"identifier":"missing-account","password":"Invalid-Password-93"}`
	page := ts.doJSON(t, http.MethodPost, "/server/auth/login", body)
	api := ts.doJSON(t, http.MethodPost, ts.base+"/server/auth/login", body)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("login page JSON = %d %q, API = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestAccountSecurityActionsJSONMatchTheirAPIs(t *testing.T) {
	ts := newTestServer(t)
	paths := []struct{ page, api string }{
		{page: "/users/security/2fa/start", api: "/users/security/2fa/start"},
		{page: "/users/security/2fa/verify", api: "/users/security/2fa/verify"},
		{page: "/users/security/recovery-keys/ack", api: "/users/security/recovery-keys/ack"},
		{page: "/users/security/2fa/disable", api: "/users/security/2fa/disable"},
		{page: "/users/security/recovery/regenerate", api: "/users/security/recovery/regenerate"},
		{page: "/users/security/sessions/session-id/revoke", api: "/users/security/sessions/session-id"},
		{page: "/users/tokens", api: "/users/tokens"},
		{page: "/users/tokens/token-id/revoke", api: "/users/tokens/token-id"},
		{page: "/users/tokens/token-id/rotate", api: "/users/tokens/token-id/rotate"},
	}
	for _, path := range paths {
		page := ts.doJSON(t, http.MethodPost, path.page, `{}`)
		method := http.MethodPost
		if strings.HasSuffix(path.api, "session-id") || strings.HasSuffix(path.api, "token-id") {
			method = http.MethodDelete
		}
		api := ts.doJSON(t, method, ts.base+path.api, `{}`)
		if page.Code != api.Code || page.Body.String() != api.Body.String() {
			t.Errorf("account security page JSON %s = %d %q, API %s %s = %d %q", path.page, page.Code, page.Body.String(), method, path.api, api.Code, api.Body.String())
		}
	}
}

func TestNotificationPagesAndActionsJSONMatchTheirAPIs(t *testing.T) {
	ts := newTestServer(t)
	tests := []struct {
		method string
		path   string
		body   string
	}{
		{method: http.MethodGet, path: "/users/notifications?unread=true&page=2&limit=10"},
		{method: http.MethodPost, path: "/users/notifications/notification-id/read", body: `{}`},
		{method: http.MethodPost, path: "/users/notifications/read-all", body: `{}`},
	}
	for _, test := range tests {
		page := ts.doJSON(t, test.method, test.path, test.body)
		api := ts.doJSON(t, test.method, ts.base+test.path, test.body)
		if page.Code != api.Code || page.Body.String() != api.Body.String() {
			t.Errorf("notification page JSON %s %s = %d %q, API = %d %q", test.method, test.path, page.Code, page.Body.String(), api.Code, api.Body.String())
		}
	}
}

func TestNotificationPreferencesPageJSONMatchesItsAPI(t *testing.T) {
	ts := newTestServer(t)
	page := ts.doJSON(t, http.MethodGet, "/users/settings/notifications", "")
	api := ts.doJSON(t, http.MethodGet, ts.base+"/users/notifications/preferences", "")
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("notification preferences page JSON = %d %q, API = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
	body := `{"webui":{"profile_updated":false}}`
	page = ts.doJSON(t, http.MethodPost, "/users/settings/notifications", body)
	api = ts.doJSON(t, http.MethodPatch, ts.base+"/users/notifications/preferences", body)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("notification preferences page JSON POST = %d %q, API PATCH = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestNotificationClearAndPasskeyRevokeJSONMatchTheirAPIs(t *testing.T) {
	ts := newTestServer(t)
	page := ts.doJSON(t, http.MethodPost, "/users/notifications/clear", `{}`)
	api := ts.doJSON(t, http.MethodDelete, ts.base+"/users/notifications", `{}`)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("notification clear page JSON = %d %q, API DELETE = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
	body := `{"current_password":"invalid"}`
	page = ts.doJSON(t, http.MethodPost, "/users/security/passkeys/17/revoke", body)
	api = ts.doJSON(t, http.MethodDelete, ts.base+"/users/security/passkeys/17", body)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("passkey revoke page JSON = %d %q, API DELETE = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestEmailVerificationPageJSONMatchesItsAPI(t *testing.T) {
	ts := newTestServer(t)
	path := "/server/auth/verify/invalid-verification-token"
	page := ts.doJSON(t, http.MethodGet, path, "")
	api := ts.doJSON(t, http.MethodGet, ts.base+path, "")
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("verification page JSON = %d %q, API form descriptor = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
	page = ts.doJSON(t, http.MethodPost, path, `{}`)
	api = ts.doJSON(t, http.MethodPost, ts.base+"/server/auth/verify", `{"token":"invalid-verification-token"}`)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("verification page JSON POST = %d %q, API = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestUserNotificationCenterAndAPIStayOwnerScoped(t *testing.T) {
	ts := newTestServer(t)
	firstSession := ts.account(t, "notifyfirst")
	secondSession := ts.account(t, "notifysecond")
	accounts := store.New(ts.db)
	first, err := accounts.UserByUsername(context.Background(), "notifyfirst")
	if err != nil {
		t.Fatalf("load first account: %v", err)
	}
	second, err := accounts.UserByUsername(context.Background(), "notifysecond")
	if err != nil {
		t.Fatalf("load second account: %v", err)
	}
	firstItem, err := ts.svc.NotifyUser(context.Background(), first.ID, model.Notification{
		Level: "warning", Title: "First owner only", Body: "Certificate expires soon", Link: "/users/security",
	})
	if err != nil {
		t.Fatalf("NotifyUser: %v", err)
	}
	if _, err := ts.svc.NotifyUser(context.Background(), second.ID, model.Notification{
		Level: "info", Title: "Second owner only", Body: "Profile updated", Link: "/users/settings",
	}); err != nil {
		t.Fatalf("NotifyUser for second owner: %v", err)
	}
	page := ts.do(t, http.MethodGet, "/users/notifications", nil, firstSession)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "First owner only") || !strings.Contains(page.Body.String(), "clear-notifications-dialog") {
		t.Fatalf("notification center response = %d: %s", page.Code, page.Body.String())
	}
	clearPage := ts.do(t, http.MethodGet, "/users/notifications/clear", nil, firstSession)
	if clearPage.Code != http.StatusOK || !strings.Contains(clearPage.Body.String(), "Clear all notifications?") || !strings.Contains(clearPage.Body.String(), `method="post" action="/users/notifications/clear"`) {
		t.Fatalf("no-JavaScript clear confirmation = %d: %s", clearPage.Code, clearPage.Body.String())
	}
	api := ts.do(t, http.MethodGet, ts.base+"/users/notifications", nil, firstSession)
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), firstItem.ID) || strings.Contains(api.Body.String(), "Second owner only") {
		t.Fatalf("owner notification API response = %d: %s", api.Code, api.Body.String())
	}
	read := ts.do(t, http.MethodPost, ts.base+"/users/notifications/"+firstItem.ID+"/read", nil, firstSession)
	if read.Code != http.StatusOK {
		t.Fatalf("mark notification read status = %d: %s", read.Code, read.Body.String())
	}
	wrongOwner := ts.do(t, http.MethodPost, ts.base+"/users/notifications/"+firstItem.ID+"/read", nil, secondSession)
	if wrongOwner.Code != http.StatusNotFound {
		t.Fatalf("cross-owner mark read status = %d, want %d (%s)", wrongOwner.Code, http.StatusNotFound, wrongOwner.Body.String())
	}
}

// TestCSRFCookieIsMintedOnAGetForm proves the double-submit token the
// forms embed actually exists as a cookie, without which every POST from
// a browser would be refused.
func TestCSRFCookieIsMintedOnAGetForm(t *testing.T) {
	ts := newTestServer(t)

	rec := ts.do(t, http.MethodGet, "/server/auth/login", nil)
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("login form Cache-Control = %q, want no-store", got)
	}
	var token string
	for _, c := range rec.Result().Cookies() {
		if c.Name == middleware.DefaultCSRFCookie {
			token = c.Value
			if c.HttpOnly {
				t.Error("csrf cookie is not readable by the form client")
			}
			if c.SameSite != http.SameSiteLaxMode {
				t.Error("csrf cookie is not SameSite=Lax")
			}
		}
	}
	if token == "" {
		t.Fatal("no csrf cookie issued")
	}
	if !strings.Contains(rec.Body.String(), token) {
		t.Error("the form does not embed the token from the cookie")
	}
}

func TestRenderCSRFFailureNegotiatesLocalizedResponses(t *testing.T) {
	ts := newTestServer(t)
	for _, tc := range []struct {
		name        string
		accept      string
		contentType string
		want        []string
	}{
		{name: "html", accept: "text/html", contentType: "text/html; charset=utf-8", want: []string{"403 Forbidden", "Reload the page and submit again.", `href="/server/auth/login"`, `href="/"`}},
		{name: "text", accept: "text/plain", contentType: "text/plain; charset=utf-8", want: []string{"CSRF token validation failed"}},
		{name: "json", accept: "application/json", contentType: "application/json", want: []string{`"error": "CSRF_FAILED"`, "CSRF token validation failed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/server/auth/login", nil)
			req.Header.Set("Accept", tc.accept)
			rec := httptest.NewRecorder()
			ts.handler.RenderCSRFFailure(rec, req)
			if rec.Code != http.StatusForbidden || rec.Header().Get("Content-Type") != tc.contentType || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response headers/status = %d %q %q", rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"))
			}
			for _, want := range tc.want {
				if !strings.Contains(rec.Body.String(), want) {
					t.Errorf("response missing %q: %s", want, rec.Body.String())
				}
			}
		})
	}
}

func TestCSRFCookieSecureFollowsTrustedRequestScheme(t *testing.T) {
	for _, test := range []struct {
		name  string
		https bool
		want  bool
	}{
		{name: "trusted HTTPS", https: true, want: true},
		{name: "HTTP", https: false, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ts := newTestServer(t)
			ts.handler.isHTTPS = func(*http.Request) bool { return test.https }
			rec := ts.do(t, http.MethodGet, "/server/auth/login", nil)
			for _, cookie := range rec.Result().Cookies() {
				if cookie.Name == middleware.DefaultCSRFCookie {
					if cookie.Secure != test.want {
						t.Fatalf("CSRF cookie Secure = %v, want %v", cookie.Secure, test.want)
					}
					return
				}
			}
			t.Fatal("no CSRF cookie issued")
		})
	}
}

// TestSignedOutUserIsSentToTheSignInPage covers the web surface's
// treatment of a missing credential: a redirect, not an API error.
func TestSignedOutUserIsSentToTheSignInPage(t *testing.T) {
	ts := newTestServer(t)

	for _, path := range []string{"/users", "/users/account", "/users/settings", "/users/security", "/users/tokens", "/orgs"} {
		t.Run(path, func(t *testing.T) {
			rec := ts.do(t, http.MethodGet, path, nil)
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusSeeOther)
			}
			if got := rec.Header().Get("Location"); got != "/server/auth/login" {
				t.Errorf("Location = %q, want %q", got, "/server/auth/login")
			}
		})
	}
}

// TestRegisterAndSignIn is the happy path across the mounted routes.
func TestRegisterAndSignIn(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "ada")

	rec := ts.do(t, http.MethodGet, "/users", nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("account page status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(rec.Body.String(), "ada") {
		t.Error("account page does not name the signed-in user")
	}
	if !strings.Contains(rec.Body.String(), `action="/users"`) {
		t.Error("profile form does not submit to the canonical /users route")
	}

	tokens := ts.do(t, http.MethodGet, "/users/tokens", nil, cookie)
	if tokens.Code != http.StatusOK || !strings.Contains(tokens.Body.String(), "Create a token") {
		t.Errorf("token page = %d, want 200 with token controls", tokens.Code)
	}
}

func TestUserTokensPageManagesTokensAndMatchesJSONAPI(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "tokenowner")

	createdOrg := ts.do(t, http.MethodPost, "/orgs", url.Values{
		"slug": {"token-team"},
		"name": {"Token Team"},
	}, session)
	if createdOrg.Code != http.StatusSeeOther {
		t.Fatalf("create organization status = %d, want %d (%s)", createdOrg.Code, http.StatusSeeOther, createdOrg.Body.String())
	}

	page := ts.do(t, http.MethodGet, "/users/tokens", nil, session)
	if page.Code != http.StatusOK {
		t.Fatalf("token page status = %d, want %d (%s)", page.Code, http.StatusOK, page.Body.String())
	}
	body := page.Body.String()
	for _, want := range []string{`<h1 class="page-title">API tokens</h1>`, `action="/users/tokens"`, `name="csrf_token"`, `name="scope"`, `name="expires_in_days"`, `name="custom_expiry_days"`} {
		if !strings.Contains(body, want) {
			t.Errorf("token page does not contain %q", want)
		}
	}
	if strings.Contains(body, "Two-factor authentication") || strings.Contains(body, "Sessions") {
		t.Error("token page renders unrelated security settings")
	}
	preferences := ts.do(t, http.MethodGet, "/server/preferences", nil)
	for _, want := range []string{`href="/server/preferences/tokens"`, `href="/server/preferences/sync"`, `class="hub-desc"`} {
		if !strings.Contains(preferences.Body.String(), want) {
			t.Errorf("preferences hub is missing registry entry markup %q", want)
		}
	}
	canonicalPage := ts.do(t, http.MethodGet, "/server/preferences/tokens", nil, session)
	if canonicalPage.Code != http.StatusOK || !strings.Contains(canonicalPage.Body.String(), `href="/server/preferences">`) {
		t.Fatalf("canonical preferences token page = %d, body=%s", canonicalPage.Code, canonicalPage.Body.String())
	}
	canonicalJSONRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
	canonicalJSONRequest.Header.Set("Accept", "application/json")
	canonicalJSONRequest.AddCookie(session)
	canonicalJSON := httptest.NewRecorder()
	ts.mux.ServeHTTP(canonicalJSON, canonicalJSONRequest)
	if canonicalJSON.Code != http.StatusNotAcceptable || !strings.Contains(canonicalJSON.Body.String(), `"error": "NOT_ACCEPTABLE"`) {
		t.Fatalf("canonical preferences token JSON = %d, body=%s; want NOT_ACCEPTABLE", canonicalJSON.Code, canonicalJSON.Body.String())
	}

	var csrf *http.Cookie
	for _, candidate := range page.Result().Cookies() {
		if candidate.Name == middleware.DefaultCSRFCookie {
			csrf = candidate
			break
		}
	}
	if csrf == nil || csrf.Value == "" {
		t.Fatal("token page did not issue the CSRF cookie required by its forms")
	}

	issued := ts.do(t, http.MethodPost, "/users/tokens", url.Values{
		"csrf_token": {csrf.Value},
		"name":       {"build-tool"},
		"org":        {"token-team"},
		"role":       {"viewer"},
	}, session, csrf)
	if issued.Code != http.StatusSeeOther || issued.Header().Get("Location") != "/users/tokens" {
		t.Fatalf("issue token response = %d, location %q; want redirect to token page", issued.Code, issued.Header().Get("Location"))
	}
	var viewCookie *http.Cookie
	for _, candidate := range issued.Result().Cookies() {
		if candidate.Name == tokenViewCookieName {
			viewCookie = candidate
		}
	}
	if viewCookie == nil || viewCookie.Value == "" || strings.Contains(viewCookie.Value, "usr_") {
		t.Fatal("token view cookie must name the token without containing its secret")
	}
	listed := ts.do(t, http.MethodGet, "/users/tokens", nil, session, viewCookie)
	if listed.Header().Get("Cache-Control") != "no-store" || !strings.Contains(listed.Body.String(), `class="copy-value api-token long-string"`) || strings.Contains(listed.Body.String(), `data-copy="`) || !strings.Contains(listed.Body.String(), `data-js-copy`) || !strings.Contains(listed.Body.String(), "usr_") {
		t.Fatal("one-time token view must show the visible credential without caching it or placing it in an attribute")
	}
	if !strings.Contains(listed.Body.String(), "build-tool") || !strings.Contains(listed.Body.String(), `action="/users/tokens/`) {
		t.Fatalf("token page does not list the created token with its revoke form: %s", listed.Body.String())
	}
	listedAgain := ts.do(t, http.MethodGet, "/users/tokens", nil, session)
	if strings.Contains(listedAgain.Body.String(), `class="copy-value api-token long-string"`) {
		t.Fatal("created token secret was shown again after its one-use view")
	}

	webJSONRequest := httptest.NewRequest(http.MethodGet, "/users/tokens", nil)
	webJSONRequest.Header.Set("Accept", "application/json")
	webJSONRequest.AddCookie(session)
	webJSON := httptest.NewRecorder()
	ts.mux.ServeHTTP(webJSON, webJSONRequest)

	apiRequest := httptest.NewRequest(http.MethodGet, ts.base+"/users/tokens", nil)
	apiRequest.AddCookie(session)
	apiJSON := httptest.NewRecorder()
	ts.mux.ServeHTTP(apiJSON, apiRequest)
	if webJSON.Code != http.StatusOK || apiJSON.Code != http.StatusOK {
		t.Fatalf("token JSON statuses = web %d, API %d; both want %d", webJSON.Code, apiJSON.Code, http.StatusOK)
	}
	if webJSON.Body.String() != apiJSON.Body.String() {
		t.Errorf("web token JSON differs from token API:\nweb: %s\napi: %s", webJSON.Body.String(), apiJSON.Body.String())
	}
	canonicalAPI := ts.do(t, http.MethodGet, ts.base+"/server/preferences/tokens", nil, session)
	if canonicalAPI.Code != http.StatusOK || canonicalAPI.Body.String() != apiJSON.Body.String() {
		t.Errorf("canonical token API = %d, body=%s, want the same token list as /users/tokens", canonicalAPI.Code, canonicalAPI.Body.String())
	}
	var listedTokens struct {
		Data []struct {
			ID    int64  `json:"id"`
			Last4 string `json:"last4"`
		} `json:"data"`
	}
	if err := json.Unmarshal(webJSON.Body.Bytes(), &listedTokens); err != nil {
		t.Fatalf("decode token collection: %v", err)
	}
	if len(listedTokens.Data) != 1 {
		t.Fatalf("listed token count = %d, want 1", len(listedTokens.Data))
	}
	if len(listedTokens.Data[0].Last4) != 4 {
		t.Fatalf("listed token last4 = %q, want four display characters", listedTokens.Data[0].Last4)
	}
	rotatePath := "/users/tokens/" + strconv.FormatInt(listedTokens.Data[0].ID, 10) + "/rotate"
	rotated := ts.do(t, http.MethodPost, rotatePath, url.Values{"csrf_token": {csrf.Value}}, session, csrf)
	if rotated.Code != http.StatusSeeOther || rotated.Header().Get("Location") != "/users/tokens" {
		t.Fatalf("rotate response = %d, location %q; want redirect to token page", rotated.Code, rotated.Header().Get("Location"))
	}
	var rotatedViewCookie *http.Cookie
	for _, candidate := range rotated.Result().Cookies() {
		if candidate.Name == tokenViewCookieName {
			rotatedViewCookie = candidate
		}
	}
	if rotatedViewCookie == nil {
		t.Fatal("rotation did not issue a one-use token view cookie")
	}
	rotatedPage := ts.do(t, http.MethodGet, "/users/tokens", nil, session, rotatedViewCookie)
	if rotatedPage.Code != http.StatusOK || rotatedPage.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rotatedPage.Body.String(), "usr_") {
		t.Fatalf("rotated token one-time view = %d %s", rotatedPage.Code, rotatedPage.Body.String())
	}
	tokenDetail := ts.do(t, http.MethodGet, ts.base+"/users/tokens/"+strconv.FormatInt(listedTokens.Data[0].ID, 10), nil, session)
	if tokenDetail.Code != http.StatusOK || !strings.Contains(tokenDetail.Body.String(), `"prefix"`) || !strings.Contains(tokenDetail.Body.String(), `"last4"`) || strings.Contains(tokenDetail.Body.String(), `"secret"`) {
		t.Fatalf("token detail status/body = %d/%s", tokenDetail.Code, tokenDetail.Body.String())
	}
	revoked := ts.do(t, http.MethodPost, "/users/tokens/"+strconv.FormatInt(listedTokens.Data[0].ID, 10)+"/revoke", url.Values{
		"csrf_token": {csrf.Value},
	}, session, csrf)
	if revoked.Code != http.StatusSeeOther || revoked.Header().Get("Location") != "/users/tokens" {
		t.Fatalf("revoke response = %d, location %q; want redirect to token page", revoked.Code, revoked.Header().Get("Location"))
	}
	revokedPage := ts.do(t, http.MethodGet, "/users/tokens", nil, session)
	if !strings.Contains(revokedPage.Body.String(), "Revoked") || strings.Contains(revokedPage.Body.String(), `action="/users/tokens/`+strconv.FormatInt(listedTokens.Data[0].ID, 10)+`/revoke"`) {
		t.Error("revoked token remains actionable on the token page")
	}
}

// TestRegistrationRejectsInvalidInput covers server-side validation,
// which PART 34 requires regardless of what the form itself allows.
func TestRegistrationRejectsInvalidInput(t *testing.T) {
	ts := newTestServer(t)
	ts.register(t, "taken", "taken@example.test", "Correct-Horse9-Battery")

	tests := []struct {
		name  string
		form  url.Values
		wants int
	}{
		{
			name:  "empty username",
			form:  url.Values{"username": {""}, "email": {"a@example.test"}, "password": {"Correct-Horse9-Battery"}},
			wants: http.StatusUnprocessableEntity,
		},
		{
			name:  "malformed email",
			form:  url.Values{"username": {"bob"}, "email": {"not-an-address"}, "password": {"Correct-Horse9-Battery"}},
			wants: http.StatusUnprocessableEntity,
		},
		{
			name:  "short password",
			form:  url.Values{"username": {"bob"}, "email": {"bob@example.test"}, "password": {"x"}},
			wants: http.StatusUnprocessableEntity,
		},
		{
			name:  "username already taken",
			form:  url.Values{"username": {"taken"}, "email": {"other@example.test"}, "password": {"Correct-Horse9-Battery"}},
			wants: http.StatusConflict,
		},
		{
			name:  "reserved username",
			form:  url.Values{"username": {"admin"}, "email": {"other@example.test"}, "password": {"Correct-Horse9-Battery"}},
			wants: http.StatusConflict,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := ts.do(t, http.MethodPost, "/server/auth/register", tt.form)
			if rec.Code != tt.wants {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tt.wants, rec.Body.String())
			}
		})
	}
}

// TestWrongPasswordAndUnknownAccountAnswerIdentically is the PART 11
// rule that a failed sign-in must not reveal which half was wrong.
func TestWrongPasswordAndUnknownAccountAnswerIdentically(t *testing.T) {
	ts := newTestServer(t)
	ts.register(t, "ada", "ada@example.test", "Correct-Horse9-Battery")

	wrongPassword := ts.do(t, http.MethodPost, "/server/auth/login", url.Values{
		"identifier": {"ada"},
		"password":   {"not the password"},
	})
	noSuchUser := ts.do(t, http.MethodPost, "/server/auth/login", url.Values{
		"identifier": {"nobody"},
		"password":   {"not the password"},
	})

	if wrongPassword.Code != noSuchUser.Code {
		t.Fatalf("status %d vs %d: a failed sign-in reveals which half was wrong",
			wrongPassword.Code, noSuchUser.Code)
	}

	// The two pages differ in the identifier the visitor typed and in
	// the fresh double-submit token, neither of which tells the visitor
	// anything they did not already supply. What must match is the
	// reason given for the refusal.
	wrongReason := errorMessage(t, wrongPassword.Body.String())
	missingReason := errorMessage(t, noSuchUser.Body.String())
	if wrongReason != missingReason {
		t.Errorf("a wrong password is refused with %q and an unknown account with %q, which distinguishes them",
			wrongReason, missingReason)
	}

	for _, c := range wrongPassword.Result().Cookies() {
		if c.Name == ts.handler.SessionCookieName() && c.Value != "" {
			t.Error("a failed sign-in issued a session")
		}
	}
}

func TestLoginAPIReportsRemainingAccountLockoutTime(t *testing.T) {
	ts := newTestServer(t)
	ts.register(t, "ada", "ada@example.test", "Correct-Horse9-Battery")
	for attempt := 1; attempt <= 5; attempt++ {
		_, err := ts.svc.Login(context.Background(), service.LoginInput{Identifier: "ada", Password: "wrong password"})
		if !errors.Is(err, service.ErrInvalidCredentials) {
			t.Fatalf("failed login %d: %v", attempt, err)
		}
	}
	request := httptest.NewRequest(http.MethodPost, ts.base+"/server/auth/login", strings.NewReader(`{"identifier":"ada","password":"Correct-Horse9-Battery"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	retryAfter, err := strconv.Atoi(response.Header().Get("Retry-After"))
	if err != nil || retryAfter < 1 || retryAfter > 900 {
		t.Fatalf("Retry-After = %q, want 1..900 seconds", response.Header().Get("Retry-After"))
	}
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), `"error": "ACCOUNT_LOCKED"`) || strings.Contains(response.Body.String(), "retry_after_seconds") {
		t.Fatalf("locked login API response = %d %s", response.Code, response.Body.String())
	}
}

// TestMemberListHidesEmailFromViewer covers the AUDIT.AI.md Pass 1 finding
// that apiMembers sent every member's email to any org Viewer. AI.md
// 62182-62196 marks email as not visible within an org; this project's own
// carve-out is user.PermMembersManage (owner/admin), so a Viewer must never
// see it while an Admin still can.
func TestMemberListHidesEmailFromViewer(t *testing.T) {
	ts := newTestServer(t)
	owner := ts.account(t, "ada")
	viewer := ts.account(t, "grace")

	created := ts.do(t, http.MethodPost, ts.base+"/orgs", url.Values{
		"slug": {"acme"},
		"name": {"Acme"},
	}, owner)
	if created.Code != http.StatusOK {
		t.Fatalf("create org: status = %d (%s)", created.Code, created.Body.String())
	}

	invited := ts.do(t, http.MethodPost, ts.base+"/orgs/acme/invites", url.Values{
		"role": {"viewer"},
	}, owner)
	if invited.Code != http.StatusOK {
		t.Fatalf("create invite: status = %d (%s)", invited.Code, invited.Body.String())
	}
	var inviteResp struct {
		Data struct {
			Code string `json:"code"`
		} `json:"data"`
	}
	if err := json.Unmarshal(invited.Body.Bytes(), &inviteResp); err != nil {
		t.Fatalf("decode invite response: %v (%s)", err, invited.Body.String())
	}
	if inviteResp.Data.Code == "" {
		t.Fatalf("invite response carried no code: %s", invited.Body.String())
	}

	accepted := ts.do(t, http.MethodPost, ts.base+"/users/invites/"+inviteResp.Data.Code, nil, viewer)
	if accepted.Code != http.StatusOK {
		t.Fatalf("accept invite: status = %d (%s)", accepted.Code, accepted.Body.String())
	}

	type member struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Role     string `json:"role"`
	}
	decode := func(rec *httptest.ResponseRecorder) []member {
		t.Helper()
		var resp struct {
			Data []member `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode member list: %v (%s)", err, rec.Body.String())
		}
		return resp.Data
	}

	asViewer := ts.do(t, http.MethodGet, ts.base+"/orgs/acme/members", nil, viewer)
	if asViewer.Code != http.StatusOK {
		t.Fatalf("member list as viewer: status = %d (%s)", asViewer.Code, asViewer.Body.String())
	}
	if strings.Contains(asViewer.Body.String(), "@example.test") {
		t.Errorf("viewer received plaintext email addresses: %s", asViewer.Body.String())
	}
	for _, m := range decode(asViewer) {
		if m.Email != "" {
			t.Errorf("member %q: email = %q, want empty for a viewer caller", m.Username, m.Email)
		}
	}

	asOwner := ts.do(t, http.MethodGet, ts.base+"/orgs/acme/members", nil, owner)
	if asOwner.Code != http.StatusOK {
		t.Fatalf("member list as owner: status = %d (%s)", asOwner.Code, asOwner.Body.String())
	}
	// AI.md's org-scoped visibility table marks email as never visible in an
	// org context, for any role — the owner gets no carve-out either.
	if strings.Contains(asOwner.Body.String(), "@example.test") {
		t.Errorf("owner received plaintext email addresses: %s", asOwner.Body.String())
	}
	found := false
	for _, m := range decode(asOwner) {
		if m.Email != "" {
			t.Errorf("member %q: email = %q, want empty even for an owner caller", m.Username, m.Email)
		}
		if m.Username == "grace" {
			found = true
		}
	}
	if !found {
		t.Fatalf("owner's member list did not include grace: %s", asOwner.Body.String())
	}
}

// errorMessage pulls the rendered failure reason out of a page.
func errorMessage(t *testing.T, body string) string {
	t.Helper()

	const marker = `class="error"`
	markerAt := strings.Index(body, marker)
	if markerAt < 0 {
		t.Fatalf("page carries no error message: %s", body)
	}
	tagEnd := strings.Index(body[markerAt:], ">")
	if tagEnd < 0 {
		t.Fatalf("unterminated error tag: %s", body)
	}
	rest := body[markerAt+tagEnd+1:]
	end := strings.Index(rest, "</p>")
	if end < 0 {
		t.Fatalf("unterminated error message: %s", body)
	}
	return strings.TrimSpace(rest[:end])
}

// TestAPIRefusesAnAnonymousRequest covers the REST surface's treatment of
// a missing credential.
func TestAPIRefusesAnAnonymousRequest(t *testing.T) {
	ts := newTestServer(t)

	for _, path := range []string{"/users", "/users/security", "/users/tokens", "/orgs"} {
		t.Run(path, func(t *testing.T) {
			rec := ts.do(t, http.MethodGet, ts.base+path, nil)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, http.StatusUnauthorized, rec.Body.String())
			}
		})
	}
}

// TestAPIAnswersASignedInCaller proves the versioned REST tree is mounted
// and shares the session the web surface issued.
func TestAPIAnswersASignedInCaller(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "ada")

	rec := ts.do(t, http.MethodGet, ts.base+"/users", nil, cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (%s)", rec.Code, http.StatusOK, rec.Body.String())
	}

	var envelope struct {
		Data struct {
			Username string `json:"username"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if envelope.Data.Username != "ada" {
		t.Errorf("username = %q, want %q", envelope.Data.Username, "ada")
	}
}

// TestAnotherOrganizationIsNotAddressable is the PART 35 isolation rule.
// A caller outside an organization must not be able to tell an
// organization they cannot reach from one that does not exist, which is
// why the answer is not-found rather than forbidden.
func TestAnotherOrganizationIsNotAddressable(t *testing.T) {
	ts := newTestServer(t)
	owner := ts.account(t, "ada")
	outsider := ts.account(t, "grace")

	created := ts.do(t, http.MethodPost, ts.base+"/orgs", url.Values{
		"slug": {"acme"},
		"name": {"Acme"},
	}, owner)
	if created.Code != http.StatusOK {
		t.Fatalf("create org: status = %d, want %d (%s)", created.Code, http.StatusOK, created.Body.String())
	}

	tests := []struct {
		name string
		path string
	}{
		{name: "the organization itself", path: ts.base + "/orgs/acme"},
		{name: "its members", path: ts.base + "/orgs/acme/members"},
		{name: "its audit trail", path: ts.base + "/orgs/acme/audit"},
		{name: "its domains", path: ts.base + "/orgs/acme/domains"},
		{name: "an organization that does not exist", path: ts.base + "/orgs/nowhere"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := ts.do(t, http.MethodGet, tt.path, nil, outsider)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, http.StatusNotFound, rec.Body.String())
			}
		})
	}

	reachable := ts.do(t, http.MethodGet, ts.base+"/orgs/acme", nil, owner)
	if reachable.Code != http.StatusOK {
		t.Fatalf("owner status = %d, want %d (%s)", reachable.Code, http.StatusOK, reachable.Body.String())
	}
}

// TestOutsiderCannotChangeAnOrganization covers write paths as well as
// reads: an isolation rule that only holds for GET is not isolation.
func TestOutsiderCannotChangeAnOrganization(t *testing.T) {
	ts := newTestServer(t)
	owner := ts.account(t, "ada")
	outsider := ts.account(t, "grace")

	created := ts.do(t, http.MethodPost, ts.base+"/orgs", url.Values{
		"slug": {"acme"},
		"name": {"Acme"},
	}, owner)
	if created.Code != http.StatusOK {
		t.Fatalf("create org: status = %d (%s)", created.Code, created.Body.String())
	}

	tests := []struct {
		name   string
		method string
		path   string
		form   url.Values
	}{
		{name: "rename it", method: http.MethodPatch, path: ts.base + "/orgs/acme", form: url.Values{"name": {"Stolen"}}},
		{name: "delete it", method: http.MethodDelete, path: ts.base + "/orgs/acme"},
		{name: "invite to it", method: http.MethodPost, path: ts.base + "/orgs/acme/invites", form: url.Values{"role": {"admin"}}},
		{name: "claim a domain for it", method: http.MethodPost, path: ts.base + "/orgs/acme/domains", form: url.Values{"domain": {"example.test"}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := ts.do(t, tt.method, tt.path, tt.form, outsider)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, http.StatusNotFound, rec.Body.String())
			}
		})
	}

	still := ts.do(t, http.MethodGet, ts.base+"/orgs/acme", nil, owner)
	if !strings.Contains(still.Body.String(), "Acme") {
		t.Error("the organization was changed by a caller outside it")
	}
}

// TestPrivateProfileIsNotFound covers the PART 34 privacy rule: a
// profile the viewer may not see answers as absent, not as refused,
// because a refusal confirms the account exists.
func TestPrivateProfileIsNotFound(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "ada")

	private := ts.do(t, http.MethodPost, "/users/account", url.Values{
		"display_name": {"Ada"},
		"visibility":   {"private"},
	}, cookie)
	if private.Code != http.StatusSeeOther {
		t.Fatalf("set visibility: status = %d (%s)", private.Code, private.Body.String())
	}

	rec := ts.do(t, http.MethodGet, ts.base+"/users/ada", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d (%s)", rec.Code, http.StatusNotFound, rec.Body.String())
	}

	missing := ts.do(t, http.MethodGet, ts.base+"/users/nobody", nil)
	if missing.Code != rec.Code {
		t.Errorf("a private profile answers %d and an absent one %d, which distinguishes them",
			rec.Code, missing.Code)
	}
}

// TestUnknownRouteUnderTheUserTreeIsNotFound proves the mounted mux
// answers its own misses rather than falling through to another PART.
func TestUnknownRouteUnderTheUserTreeIsNotFound(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "ada")

	rec := ts.do(t, http.MethodGet, ts.base+"/users/security/nothing-here", nil, cookie)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d (%s)", rec.Code, http.StatusNotFound, rec.Body.String())
	}
}

// TestIsPublicPathDrawsTheLineAtTheAPI guards the two halves of the
// contract this handler hands the authentication stage: no path outside
// this handler may be refused on its behalf, the server-rendered pages
// answer for themselves so a browser gets a redirect rather than a bare
// 401, and the REST tree is refused up front.
func TestIsPublicPathDrawsTheLineAtTheAPI(t *testing.T) {
	ts := newTestServer(t)

	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "the index", path: "/", want: true},
		{name: "health", path: "/server/healthz", want: true},
		{name: "the admin panel", path: "/server/administration", want: true},
		{name: "sign in", path: "/server/auth/login", want: true},
		{name: "a vanity profile", path: "/users/ada", want: true},
		{name: "the account page", path: "/users/account", want: true},
		{name: "the security page", path: "/users/security", want: true},
		{name: "an organization page", path: "/orgs/acme/members", want: true},
		{name: "the api profile route", path: ts.base + "/users/ada", want: true},
		{name: "the public API text route", path: ts.base + "/server/about.txt", want: true},
		{name: "primary admin passkey challenge", path: ts.base + "/server/auth/passkey/primary/challenge", want: true},
		{name: "primary admin passkey verification", path: ts.base + "/server/auth/passkey/primary/verify", want: true},
		{name: "the public profile text route", path: ts.base + "/users/ada.txt", want: true},
		{name: "the MCP help API", path: ts.base + "/server/help/mcp", want: true},
		{name: "the DPO API", path: ts.base + "/server/dpo", want: true},
		{name: "the public data search API", path: ts.base + "/data/cve/search", want: true},
		{name: "the public data record API", path: ts.base + "/data/cve/CVE-2025-0001", want: true},
		{name: "the api account route", path: ts.base + "/users", want: false},
		{name: "the protected account text route", path: ts.base + "/users.txt", want: false},
		{name: "the api security route", path: ts.base + "/users/security", want: false},
		{name: "an api organization route", path: ts.base + "/orgs/acme/members", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ts.handler.IsPublicPath(tt.path); got != tt.want {
				t.Errorf("IsPublicPath(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}
