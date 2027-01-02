package admin

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/notify"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	serverstore "github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/server/template"
)

// newTestHandler builds a Handler over the real service from
// newTestService (see service_test.go), so the routes under test see
// the same database constraints the running server does. isRegularUser
// is nil unless a test supplies one.
func newTestHandler(t *testing.T, isRegularUser func(*http.Request) bool) (*Handler, *Service, string) {
	t.Helper()

	svc, serverDB := newTestService(t)
	token := seedSetupToken(t, serverDB)

	pages, err := template.New()
	if err != nil {
		t.Fatalf("template.New: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.SetPath(filepath.Join(t.TempDir(), "server.yml"))
	h, err := New(Options{
		Service:       svc,
		SecurityDB:    svc.serverDB,
		Config:        cfg,
		Templates:     pages,
		IsRegularUser: isRegularUser,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h, svc, token
}

// createAdmin completes first-run setup and returns the session token
// for the resulting Primary Admin.
func createAdmin(t *testing.T, svc *Service, token string) string {
	t.Helper()
	ctx := context.Background()
	if _, err := svc.CompleteSetup(ctx, token, "site-manager", "root@example.test", "correct horse battery staple"); err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	sessionToken, _, err := svc.Login(ctx, "site-manager", "correct horse battery staple", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	return sessionToken
}

func TestForcedPasswordChangeRestrictsAdminPanelRoutes(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	account, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatalf("CurrentAdmin: %v", err)
	}
	if err := svc.store.RequirePasswordChange(context.Background(), account.ID); err != nil {
		t.Fatalf("RequirePasswordChange: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/", nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/password/change-required" {
		t.Fatalf("restricted admin panel request: status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
}

func TestAdminPasskeySetupPageAndChallengeRoute(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher(key, 1)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSecurityCipher(cipher)
	h.resolveOrigin = func(*http.Request) (string, string) { return "https", "https://admin.example.test" }
	base := h.config.AdminBasePath() + "/site-manager/profile/security"
	request := httptest.NewRequest(http.MethodGet, base, nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	h.Web().ServeHTTP(page, request)
	for _, want := range []string{`id="admin-passkey-registration"`, `profile/security/passkey/setup`, `profile/security/passkey.js`} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), want) {
			t.Fatalf("admin security page is missing passkey markup %q: %d %s", want, page.Code, page.Body.String())
		}
	}
	startPath := base + "/passkey/setup"
	form := url.Values{"current_password": {"correct horse battery staple"}, "name": {"Test laptop"}}
	start := httptest.NewRequest(http.MethodPost, startPath, strings.NewReader(form.Encode()))
	start.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	start.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, start)
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			ChallengeID string `json:"challenge_id"`
			Options     struct {
				PublicKey struct {
					Challenge string `json:"challenge"`
					RP        struct {
						ID string `json:"id"`
					} `json:"rp"`
				} `json:"publicKey"`
			} `json:"options"`
		} `json:"data"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &envelope) != nil || !envelope.OK || envelope.Data.ChallengeID == "" || envelope.Data.Options.PublicKey.Challenge == "" || envelope.Data.Options.PublicKey.RP.ID != "admin.example.test" {
		t.Fatalf("admin passkey setup response: %d %s", response.Code, response.Body.String())
	}
}

func TestNewRequiresServiceAndConfig(t *testing.T) {
	svc := &Service{}
	tests := []struct {
		name string
		opts Options
	}{
		{name: "missing service", opts: Options{Config: config.DefaultConfig()}},
		{name: "missing config", opts: Options{Service: svc}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.opts); err == nil {
				t.Fatal("New: expected an error")
			}
		})
	}
}

func TestSetupPageBeforeAndAfterSetup(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	mux := h.Web()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/setup?token="+token, nil)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET setup before completion: status = %d, want %d", rec.Code, http.StatusOK)
	}
	if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), `name="token" value="`) {
		t.Fatal("GET setup must not place a setup token from the query into the page")
	}
	if !strings.Contains(rec.Body.String(), `name="setup_token"`) {
		t.Fatal("GET setup: expected the initial setup-token entry field")
	}
	configPage := httptest.NewRecorder()
	configRequest := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/setup", nil)
	configData := h.setupPageData("config", token)
	h.render(configPage, configRequest, http.StatusOK, "adminsetup", h.translate(configPage, configRequest, "admin_panel.setup_title"), configData)
	if configPage.Code != http.StatusOK || !strings.Contains(configPage.Body.String(), `<option value="debug"`) || !strings.Contains(configPage.Body.String(), "Debug") {
		t.Fatalf("setup config page is missing the localized debug mode option: status=%d body=%s", configPage.Code, configPage.Body.String())
	}

	createAdmin(t, svc, token)

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/setup", nil)
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("GET setup after completion: status = %d, want %d", rec.Code, http.StatusSeeOther)
	}
	if got := rec.Header().Get("Location"); got != "/server/auth/login" {
		t.Fatalf("GET setup after completion: Location = %q, want %q", got, "/server/auth/login")
	}
}

func TestRestoreReauthenticationPageConsumesTokenAndPreservesAdmin(t *testing.T) {
	h, svc, initialToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, initialToken)
	primary, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatal(err)
	}
	restoreToken, err := security.GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.EnsureSecret(context.Background(), svc.serverDB, security.SecretRestoreReauthToken, func() (string, error) {
		return security.HashToken(restoreToken), nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(context.Background(), svc.serverDB, database.TimeoutWrite,
		`INSERT INTO restore_reauth_state (id, pending) VALUES (1, 1)`); err != nil {
		t.Fatal(err)
	}

	mux := h.Web()
	page := httptest.NewRecorder()
	mux.ServeHTTP(page, httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/setup?reauth=1", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Restore Primary Admin access") || strings.Contains(page.Body.String(), `name="username"`) {
		t.Fatalf("restore re-auth page status/body = %d/%s", page.Code, page.Body.String())
	}

	form := url.Values{"restore_reauth": {"1"}, "token": {restoreToken}}
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/setup", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != h.config.AdminBasePath()+"/" {
		t.Fatalf("restore re-auth POST status/location = %d/%q, want redirect to admin dashboard", rec.Code, rec.Header().Get("Location"))
	}
	cookie := rec.Result().Cookies()
	var restoredSession string
	for _, item := range cookie {
		if item.Name == SessionCookieName(h.config) {
			restoredSession = item.Value
		}
	}
	if restoredSession == "" {
		t.Fatal("restore re-auth did not issue the admin session cookie")
	}
	reauthenticated, err := svc.CurrentAdmin(context.Background(), restoredSession)
	if err != nil || reauthenticated.ID != primary.ID {
		t.Fatalf("restore re-authenticated admin = %+v, err %v, want %d", reauthenticated, err, primary.ID)
	}
}

func TestAdminCSRFCookieIsReadableAndUsesTrustedHTTPS(t *testing.T) {
	h, _, token := newTestHandler(t, nil)
	h.isHTTPS = func(*http.Request) bool { return true }
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/setup?token="+token, nil)
	rec := httptest.NewRecorder()
	h.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET setup status = %d, want %d", rec.Code, http.StatusOK)
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == middleware.DefaultCSRFCookie {
			if cookie.HttpOnly {
				t.Fatal("admin CSRF cookie must be readable for double-submit forms")
			}
			if !cookie.Secure {
				t.Fatal("admin CSRF cookie is not Secure for trusted HTTPS")
			}
			return
		}
	}
	t.Fatal("admin setup page did not mint a CSRF cookie")
}

func TestSetupTokenPostRendersFirstStepAtSameURL(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	mux := h.Web()

	form := url.Values{
		"setup_token": {token},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/setup", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: "pre-setup-token"})
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST setup token: status = %d, want %d, body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `action="`+h.config.AdminBasePath()+`/setup/account"`) {
		t.Fatal("POST setup token did not render the first account step at the same URL")
	}
	progress, err := svc.SetupProgress(context.Background())
	if err != nil || progress.Account != "pending" {
		t.Fatalf("setup progress after token verification = %+v, error = %v", progress, err)
	}
}

func TestSetupReservedAdminNameUsesConflictResponse(t *testing.T) {
	h, _, token := newTestHandler(t, nil)
	form := url.Values{
		"setup_token":      {token},
		"username":         {"administrator"},
		"email":            {"admin@example.test"},
		"password":         {"correct horse battery staple"},
		"confirm_password": {"correct horse battery staple"},
	}
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/setup/account", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST setup reserved username: status = %d, want %d", rec.Code, http.StatusConflict)
	}
	if !strings.Contains(rec.Body.String(), `name="username" value="administrator"`) {
		t.Fatal("POST setup reserved username: expected submitted name to be preserved")
	}
}

func TestSetupWrongToken(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	mux := h.Web()

	form := url.Values{
		"setup_token": {"not-the-real-token"},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/setup", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST setup wrong token: status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestSetupAlreadyComplete(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	createAdmin(t, svc, token)
	mux := h.Web()

	form := url.Values{
		"setup_token": {token},
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/setup", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST setup already complete: status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestDashboardIsolation(t *testing.T) {
	tests := []struct {
		name          string
		isRegularUser func(*http.Request) bool
		signInAdmin   bool
		wantStatus    int
		wantLocation  string
	}{
		{
			name:         "unauthenticated goes to shared login",
			wantStatus:   http.StatusSeeOther,
			wantLocation: "/server/auth/login",
		},
		{
			name:          "regular user goes to their own dashboard",
			isRegularUser: func(*http.Request) bool { return true },
			wantStatus:    http.StatusSeeOther,
			wantLocation:  "/users",
		},
		{
			name:        "admin session sees the panel",
			signInAdmin: true,
			wantStatus:  http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, svc, token := newTestHandler(t, tc.isRegularUser)
			mux := h.Web()

			req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/", nil)
			if tc.signInAdmin {
				sessionToken := createAdmin(t, svc, token)
				req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
				h.started = time.Now().Add(-26*time.Hour - 3*time.Minute)
			}

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("dashboard: status = %d, want %d, body: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantLocation != "" {
				if got := rec.Header().Get("Location"); got != tc.wantLocation {
					t.Fatalf("dashboard: Location = %q, want %q", got, tc.wantLocation)
				}
			}
			if tc.signInAdmin && !strings.Contains(rec.Body.String(), "1d 2h 3m") {
				t.Fatalf("dashboard: uptime missing from page: %s", rec.Body.String())
			}
		})
	}
}

func TestAdminFooterShowsLiveServerHealth(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	status := template.AdminServerStatus{Healthy: true, StatusText: "Healthy"}
	h.serverStatus = func(context.Context) template.AdminServerStatus { return status }
	session := createAdmin(t, svc, token)
	mux := h.Web()
	for _, tc := range []struct {
		status template.AdminServerStatus
		label  string
		class  string
	}{
		{status: template.AdminServerStatus{Healthy: true, StatusText: "Healthy"}, label: "Healthy", class: "status-ok"},
		{status: template.AdminServerStatus{Degraded: true, StatusText: "Degraded"}, label: "Degraded", class: "status-warning"},
		{status: template.AdminServerStatus{Degraded: true, StatusText: "Restart Required"}, label: "Restart Required", class: "status-warning"},
		{status: template.AdminServerStatus{StatusText: "Issues"}, label: "Issues", class: "status-error"},
	} {
		status = tc.status
		req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/", nil)
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.label) || !strings.Contains(rec.Body.String(), tc.class) {
			t.Fatalf("footer status %q: HTTP %d, missing label or class in page", tc.label, rec.Code)
		}
	}
}

func TestFormatUptime(t *testing.T) {
	if got := formatUptime(26*time.Hour + 3*time.Minute); got != "1d 2h 3m" {
		t.Fatalf("formatUptime() = %q, want %q", got, "1d 2h 3m")
	}
	if got := formatUptime(-time.Minute); got != "0d 0h 0m" {
		t.Fatalf("formatUptime() for negative duration = %q, want %q", got, "0d 0h 0m")
	}
}

func TestAdminSettingsAndInfoRequireSession(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	mux := h.Web()

	for _, path := range []string{h.config.AdminBasePath() + "/settings", h.config.AdminBasePath() + "/ssl", h.config.AdminBasePath() + "/info", h.config.AdminBasePath() + "/scheduler", h.config.AdminBasePath() + "/logs", h.config.AdminBasePath() + "/email", h.config.AdminBasePath() + "/tracking"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/server/auth/login" {
			t.Fatalf("GET %s without session: status = %d, location = %q", path, rec.Code, rec.Header().Get("Location"))
		}
	}

	sessionToken := createAdmin(t, svc, token)
	for _, path := range []string{h.config.AdminBasePath() + "/settings", h.config.AdminBasePath() + "/info"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s with session: status = %d, body = %s", path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "/static/css/admin.css?v=") {
			t.Fatalf("GET %s: admin stylesheet link missing", path)
		}
	}
}

func TestAdminSettingsShowsEffectiveSettingSources(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	h.config.SetSource("branding.title", "environment variable APPLICATION_NAME")
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/settings", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec := httptest.NewRecorder()
	h.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET settings: status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, want := range []string{
		`name="pxe_max_upload_bytes"`,
		`Source: built-in default`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("settings page missing %q", want)
		}
	}
}

func TestAdminTrackingSettingsRequireSessionAndRenderProviderForm(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	path := h.config.AdminBasePath() + "/tracking"
	unauthenticated := httptest.NewRecorder()
	h.Web().ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, path, nil))
	if unauthenticated.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated tracking page status = %d", unauthenticated.Code)
	}
	session := createAdmin(t, svc, token)
	h.config.Server.Tracking = config.Tracking{Type: "matomo", ID: "1", URL: "https://analytics.example.test"}
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="analytics.provider"`) || !strings.Contains(response.Body.String(), `value="plausible"`) || !strings.Contains(response.Body.String(), `action="`+path+`/test"`) {
		t.Fatalf("tracking page status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminTrackingSettingsSaveValidatesAndPersists(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	session := createAdmin(t, svc, token)
	path := h.config.AdminBasePath() + "/tracking"
	post := func(values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		response := httptest.NewRecorder()
		h.Web().ServeHTTP(response, request)
		return response
	}
	valid := post(url.Values{"analytics.provider": {"matomo"}, "id": {"1"}, "url": {"https://analytics.example.test"}})
	want := config.Tracking{Type: "matomo", ID: "1", URL: "https://analytics.example.test"}
	if valid.Code != http.StatusSeeOther || valid.Header().Get("Location") != path+"?saved=1" || h.config.Server.Tracking != want {
		t.Fatalf("valid tracking save: status=%d tracking=%+v body=%s", valid.Code, h.config.Server.Tracking, valid.Body.String())
	}
	get := httptest.NewRequest(http.MethodGet, valid.Header().Get("Location"), nil)
	get.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	saved := httptest.NewRecorder()
	h.Web().ServeHTTP(saved, get)
	if saved.Code != http.StatusOK || !strings.Contains(saved.Body.String(), "Tracking settings saved.") {
		t.Fatalf("saved tracking page: status=%d body=%s", saved.Code, saved.Body.String())
	}
	invalid := post(url.Values{"analytics.provider": {"google"}, "id": {"invalid"}})
	if invalid.Code != http.StatusBadRequest || h.config.Server.Tracking != want {
		t.Fatalf("invalid tracking save: status=%d tracking=%+v body=%s", invalid.Code, h.config.Server.Tracking, invalid.Body.String())
	}
}

func TestAdminOwnProfilePageShowsNoJSPasswordForm(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	request := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/site-manager/profile", nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET own profile: status = %d, body = %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{
		"name=\"current_password\"", "name=\"new_password\"", "name=\"csrf_token\"",
		"/server/administration/site-manager/profile/password", "minlength=\"8\"",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("profile page missing %q", expected)
		}
	}
	if !strings.Contains(response.Body.String(), ">Profile</a>") {
		t.Error("profile page is not linked from the authenticated admin navigation")
	}
}

func TestAdminPasswordChangeKeepsCurrentSessionAndRevokesOthers(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	currentSession := createAdmin(t, svc, setupToken)
	secondSession, admin, err := svc.Login(context.Background(), "site-manager", "correct horse battery staple", "127.0.0.1", "other-session")
	if err != nil {
		t.Fatalf("create second admin session: %v", err)
	}
	if _, _, err := database.EnsureSecret(context.Background(), svc.serverDB, security.SecretCSRF, security.GenerateSecret); err != nil {
		t.Fatalf("ensure CSRF secret: %v", err)
	}
	profileURL := h.config.AdminBasePath() + "/" + admin.Username + "/profile"
	pageRequest := httptest.NewRequest(http.MethodGet, profileURL, nil)
	pageRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: currentSession})
	pageResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(pageResponse, pageRequest)
	var csrf string
	for _, cookie := range pageResponse.Result().Cookies() {
		if cookie.Name == middleware.DefaultCSRFCookie {
			csrf = cookie.Value
		}
	}
	if pageResponse.Code != http.StatusOK || csrf == "" {
		t.Fatalf("profile page did not issue a CSRF token: %d %s", pageResponse.Code, pageResponse.Body.String())
	}
	form := url.Values{
		"csrf_token": {csrf}, "current_password": {"correct horse battery staple"},
		"new_password": {"a sufficiently long passphrase"},
	}
	request := httptest.NewRequest(http.MethodPost, profileURL+"/password", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: currentSession})
	request.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != profileURL {
		t.Fatalf("web password change = %d %q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if _, err := svc.CurrentAdmin(context.Background(), currentSession); err != nil {
		t.Fatalf("initiating browser session was revoked: %v", err)
	}
	if _, err := svc.CurrentAdmin(context.Background(), secondSession); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("other browser session remains valid: %v", err)
	}
}

func TestAdminEmailSettingsProtectAndPersistSMTPPassword(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	session := createAdmin(t, svc, token)
	h.fqdn = func() string { return "mail.example.test" }
	mux := h.Web()
	form := url.Values{
		"host": {"smtp.example.test"}, "port": {"2525"}, "username": {"mailer"},
		"password": {"mail-secret-value"}, "tls": {"starttls"},
		"from_name": {"Redxt"}, "from_email": {"no-reply@example.test"},
	}
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/email", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "result=saved") {
		t.Fatalf("save email settings: status=%d location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if h.config.Server.Notifications.Email.SMTP.Password != "mail-secret-value" {
		t.Fatal("SMTP password was not applied to live config")
	}
	serverYAML, err := os.ReadFile(h.config.Path())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), "mail-secret-value") {
		t.Fatal("SMTP password leaked into server.yml")
	}
	secretsYAML, err := os.ReadFile(filepath.Join(filepath.Dir(h.config.Path()), "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretsYAML), "mail-secret-value") {
		t.Fatal("SMTP password was not persisted in secrets.yml")
	}
	req = httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/email", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "mail-secret-value") || !strings.Contains(rec.Body.String(), "password_saved") && !strings.Contains(rec.Body.String(), "A password is already stored") {
		t.Fatalf("email settings page exposed or omitted password state: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAdminEmailTemplateEditPreviewSaveAndReset(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	session := createAdmin(t, svc, token)
	h.fqdn = func() string { return "mail.example.test" }
	mux := h.Web()
	base := h.config.AdminBasePath()
	req := httptest.NewRequest(http.MethodGet, base+"/email/templates", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "password_reset") {
		t.Fatalf("template list: status=%d body=%s", rec.Code, rec.Body.String())
	}
	form := url.Values{"subject": {"Hello {app_name} {fqdn}"}, "body": {"Message from {app_name}.\n"}}
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, base+path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	rec = post("/email/templates/test/preview", form)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Hello redxt mail.example.test") || !strings.Contains(rec.Body.String(), "Message from redxt.") {
		t.Fatalf("template preview: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = post("/email/templates/test", form)
	if rec.Code != http.StatusSeeOther || !notify.HasOverride(filepath.Dir(h.config.Path()), "test") {
		t.Fatalf("save template: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = post("/email/templates/test/reset", url.Values{"confirm": {"wrong"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("reset without confirmation: status=%d", rec.Code)
	}
	rec = post("/email/templates/test/reset", url.Values{"confirm": {"test"}})
	if rec.Code != http.StatusSeeOther || notify.HasOverride(filepath.Dir(h.config.Path()), "test") {
		t.Fatalf("confirmed reset: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAdminLogsViewerAndAuditClearProtection(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	session := createAdmin(t, svc, token)
	h.logRoot = t.TempDir()
	var auditContent strings.Builder
	for i := 0; i < logPageSize+1; i++ {
		_, _ = auditContent.WriteString(`{"time":"2026-12-15T12:00:00Z","message":"immutable audit ` + strconv.Itoa(i) + `"}` + "\n")
	}
	for filename, contents := range map[string]string{"access.log": "first entry\nsecond entry\n", "audit.log": auditContent.String()} {
		if err := os.WriteFile(filepath.Join(h.logRoot, filename), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	mux := h.Web()
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/logs?type=access&search=second", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "second entry") || strings.Contains(rec.Body.String(), "first entry") {
		t.Fatalf("filtered logs page: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `<nav class="breadcrumb" aria-label="Breadcrumb">`) || !strings.Contains(rec.Body.String(), `<a href="`+h.config.AdminBasePath()+`">Dashboard</a>`) {
		t.Fatalf("admin section breadcrumb is missing: %s", rec.Body.String())
	}
	localizedReq := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/logs?type=access&limit=1000&lang=de", nil)
	localizedReq.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	localizedRec := httptest.NewRecorder()
	mux.ServeHTTP(localizedRec, localizedReq)
	if localizedRec.Code != http.StatusOK || !strings.Contains(localizedRec.Body.String(), `<option value="1000" selected>1.000</option>`) || !strings.Contains(localizedRec.Body.String(), "Seite 1 von 1") {
		t.Fatalf("localized logs count display: status=%d body=%s", localizedRec.Code, localizedRec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/logs/audit?q=immutable&since=2026-12-01T00%3A00%3A00Z&until=2026-12-30T00%3A00%3A00Z&limit=500&page=2", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `http-equiv="refresh"`) || !strings.Contains(rec.Body.String(), "immutable audit 0") || strings.Contains(rec.Body.String(), "/logs/audit/clear") {
		t.Fatalf("audit logs page: status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, filter := range []string{"q=immutable", "since=2026-12-01T00%3A00%3A00Z", "until=2026-12-30T00%3A00%3A00Z", "limit=500", "refresh=30"} {
		if !strings.Contains(rec.Body.String(), filter) {
			t.Fatalf("audit refresh link does not preserve %q: %s", filter, rec.Body.String())
		}
	}
	activeReq := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/logs/audit?q=immutable&since=2026-12-01T00%3A00%3A00Z&until=2026-12-30T00%3A00%3A00Z&limit=500&refresh=30&page=2", nil)
	activeReq.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	activeRec := httptest.NewRecorder()
	mux.ServeHTTP(activeRec, activeReq)
	if activeRec.Code != http.StatusOK || !strings.Contains(activeRec.Body.String(), `<meta http-equiv="refresh" content="30">`) || !strings.Contains(activeRec.Body.String(), `Auto-refresh: ON`) {
		t.Fatalf("auto-refresh logs page: status=%d body=%s", activeRec.Code, activeRec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/logs/audit/download", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != auditContent.String() || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Disposition") == "" {
		t.Fatalf("audit download: status=%d body=%q", rec.Code, rec.Body.String())
	}
	admin, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatalf("read current admin: %v", err)
	}
	ownPage := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/"+admin.Username+"/notifications/preferences", nil)
	ownPage.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	ownRec := httptest.NewRecorder()
	mux.ServeHTTP(ownRec, ownPage)
	if ownRec.Code != http.StatusOK || !strings.Contains(ownRec.Body.String(), `>Dashboard</a>`) || !strings.Contains(ownRec.Body.String(), `>`+admin.Username+`</span>`) {
		t.Fatalf("admin account breadcrumb: status=%d body=%s", ownRec.Code, ownRec.Body.String())
	}
	form := url.Values{"confirm": {"CLEAR"}}
	req = httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/logs/audit/clear", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("clear audit: status=%d body=%s", rec.Code, rec.Body.String())
	}
	form = url.Values{"confirm": {"CLEAR"}}
	req = httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/logs/access/clear", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	data, err := os.ReadFile(filepath.Join(h.logRoot, "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusSeeOther || len(data) != 0 {
		t.Fatalf("clear access: status=%d contents=%q", rec.Code, data)
	}
}

func TestSSLPageRequiresAdminAndShowsEffectiveSettings(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	base := h.config.AdminBasePath()
	unauthenticated := httptest.NewRecorder()
	h.Web().ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, base+"/ssl", nil))
	if unauthenticated.Code != http.StatusSeeOther {
		t.Fatal("unauthenticated SSL page request must redirect to the shared login")
	}

	h.config.Server.SSL.Enabled = true
	h.config.Server.SSL.Port = 8443
	h.config.Server.SSL.Cert = "/etc/redxt/tls/server.crt"
	h.config.Server.SSL.Key = "/etc/redxt/tls/server.key"
	h.config.Server.SSL.MinVersion = "TLS1.3"
	h.config.Server.SSL.LetsEncrypt.Enabled = true
	h.config.Server.SSL.LetsEncrypt.Email = "tls@example.test"
	h.config.Server.SSL.LetsEncrypt.Staging = true
	h.config.Server.SSL.LetsEncrypt.Challenge = "tls-alpn-01"
	h.config.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "never-render-this-token"}
	sessionToken := createAdmin(t, svc, token)
	req := httptest.NewRequest(http.MethodGet, base+"/ssl", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec := httptest.NewRecorder()
	h.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated SSL page status = %d, want %d", rec.Code, http.StatusOK)
	}
	for _, want := range []string{"SSL/TLS settings", "8443", "/etc/redxt/tls/server.crt", "tls@example.test", "tls-alpn-01", "CF_DNS_API_TOKEN"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("SSL page does not show %q", want)
		}
	}
	if strings.Contains(rec.Body.String(), "never-render-this-token") {
		t.Fatal("SSL page exposed DNS provider credential value")
	}
	if !strings.Contains(rec.Body.String(), `href="`+base+`/ssl" aria-current="page"`) {
		t.Error("SSL navigation item is not marked current")
	}
}

func TestSaveDNSCredentialsEncryptsWriteOnlyValues(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	h.config.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	h.config.Server.Security.EncryptionKeyVersion = 1
	h.config.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	sessionToken := createAdmin(t, svc, token)
	incomplete := url.Values{
		"credential_CF_API_EMAIL": {"operator@example.test"},
		"current_password":        {"correct horse battery staple"},
	}
	badRequest := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/ssl/dns-credentials", strings.NewReader(incomplete.Encode()))
	badRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	badResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(badResponse, badRequest)
	if badResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(badResponse.Body.String(), "CF_API_KEY") {
		t.Fatalf("POST incomplete DNS credentials: status = %d, body = %s", badResponse.Code, badResponse.Body.String())
	}
	form := url.Values{
		"credential_CF_DNS_API_TOKEN": {"never-write-this-token"},
		"current_password":            {"correct horse battery staple"},
	}
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/ssl/dns-credentials", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec := httptest.NewRecorder()
	h.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != h.config.AdminBasePath()+"/ssl?saved=1" {
		t.Fatalf("POST DNS credentials: status = %d, location = %q, body = %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if got := h.config.Server.SSL.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"]; got != "never-write-this-token" {
		t.Fatalf("live DNS credential = %q, want submitted value", got)
	}
	secretsPath := filepath.Join(filepath.Dir(h.config.Path()), "secrets.yml")
	secrets, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read secrets file: %v", err)
	}
	if !strings.Contains(string(secrets), "enc:v1:") || strings.Contains(string(secrets), "never-write-this-token") {
		t.Fatalf("DNS credential was not encrypted in secrets.yml: %s", secrets)
	}
}

func TestSaveSSLSettingsUploadsValidatedCertificatePair(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, token)
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer tlsServer.Close()
	certificate := tlsServer.TLS.Certificates[0]
	var certPEM []byte
	for _, der := range certificate.Certificate {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	if err != nil {
		t.Fatalf("marshal TLS private key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for name, value := range map[string]string{"min_version": "TLS1.2", "acme_challenge": "http-01"} {
		if err := form.WriteField(name, value); err != nil {
			t.Fatalf("write %s field: %v", name, err)
		}
	}
	for name, contents := range map[string][]byte{"cert_file": certPEM, "key_file": keyPEM} {
		part, err := form.CreateFormFile(name, name+".pem")
		if err != nil {
			t.Fatalf("create %s upload: %v", name, err)
		}
		if _, err := part.Write(contents); err != nil {
			t.Fatalf("write %s upload: %v", name, err)
		}
	}
	if err := form.Close(); err != nil {
		t.Fatalf("close multipart form: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/ssl", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec := httptest.NewRecorder()
	h.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST uploaded SSL pair: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	certPath, keyPath := h.config.Server.SSL.Cert, h.config.Server.SSL.Key
	if certPath == "" || keyPath == "" || filepath.Dir(certPath) != filepath.Dir(keyPath) || !strings.Contains(certPath, string(filepath.Join("ssl", "uploads"))) {
		t.Fatalf("uploaded SSL paths = %q and %q, want a stored pair under ssl/uploads", certPath, keyPath)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat uploaded private key: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("uploaded private key mode = %04o, want 0600", keyInfo.Mode().Perm())
	}
}

func TestAdminAPISSLUsesBearerAdminTokensAndRedactsCredentials(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	adminAccount, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatalf("resolve primary admin: %v", err)
	}
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate operator token: %v", err)
	}
	h.config.Server.Token = operatorToken
	h.config.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	h.config.Server.Security.EncryptionKeyVersion = 1
	h.config.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "never-return-this-value"}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath()

	unauthorized := httptest.NewRecorder()
	api.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, base+"/ssl", nil))
	if unauthorized.Code != http.StatusUnauthorized || !strings.Contains(unauthorized.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("GET without bearer token: status = %d, authenticate = %q", unauthorized.Code, unauthorized.Header().Get("WWW-Authenticate"))
	}

	request := httptest.NewRequest(http.MethodGet, base+"/ssl", nil)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"dns_credential_names"`) {
		t.Fatalf("GET with operator token: status = %d, body = %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "never-return-this-value") {
		t.Fatal("admin SSL API exposed a DNS credential value")
	}

	operatorPatch := httptest.NewRequest(http.MethodPatch, base+"/ssl", strings.NewReader(`{"min_version":"TLS1.3","letsencrypt":{"enabled":false}}`))
	operatorPatch.Header.Set("Authorization", "Bearer "+operatorToken)
	operatorPatch.Header.Set("Content-Type", "application/json")
	patched := httptest.NewRecorder()
	api.ServeHTTP(patched, operatorPatch)
	if patched.Code != http.StatusOK || h.config.Server.SSL.MinVersion != "TLS1.3" {
		t.Fatalf("PATCH with operator token: status = %d, min_version = %q, body = %s", patched.Code, h.config.Server.SSL.MinVersion, patched.Body.String())
	}

	adminToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate read-only admin token: %v", err)
	}
	if _, err := database.ExecContext(context.Background(), h.svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, ?, ?, ?, ?)`,
		string(security.OwnerAdmin), adminAccount.ID, "monitoring", security.HashToken(adminToken), security.TokenPrefixDisplay(adminToken), string(security.ScopeRead)); err != nil {
		t.Fatalf("insert admin API token: %v", err)
	}
	patch := httptest.NewRequest(http.MethodPatch, base+"/ssl", strings.NewReader(`{"enabled":true}`))
	patch.Header.Set("Authorization", "Bearer "+adminToken)
	patch.Header.Set("Content-Type", "application/json")
	forbidden := httptest.NewRecorder()
	api.ServeHTTP(forbidden, patch)
	if forbidden.Code != http.StatusForbidden {
		t.Fatalf("PATCH with read-only admin token: status = %d, body = %s", forbidden.Code, forbidden.Body.String())
	}

	renew := httptest.NewRequest(http.MethodPost, base+"/ssl/renew", nil)
	renew.Header.Set("Authorization", "Bearer "+operatorToken)
	renewUnavailable := httptest.NewRecorder()
	api.ServeHTTP(renewUnavailable, renew)
	if renewUnavailable.Code != http.StatusConflict {
		t.Fatalf("POST renewal without TLS manager: status = %d, body = %s", renewUnavailable.Code, renewUnavailable.Body.String())
	}
}

func TestAdminAPIAuthenticatesClusterAPIKeyAfterCataloguedTokens(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	ctx := context.Background()
	key := strings.Repeat("c", 64)
	initialized, err := database.InitializeClusterAPIKey(ctx, h.svc.serverDB, key)
	if err != nil || !initialized {
		t.Fatalf("InitializeClusterAPIKey() = %v, %v", initialized, err)
	}
	request := httptest.NewRequest(http.MethodGet, h.config.APIBasePath()+h.config.AdminBasePath()+"/ssl", nil)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	jsonAPIForTest(h).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET SSL with cluster API key: status = %d, body = %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, h.config.APIBasePath()+h.config.AdminBasePath()+"/ssl", nil)
	request.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 64))
	response = httptest.NewRecorder()
	jsonAPIForTest(h).ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("GET SSL with wrong cluster key: status = %d, body = %s", response.Code, response.Body.String())
	}
}

func TestAdminAPIReplacesAndRemovesClusterAPIKey(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	ctx := context.Background()
	oldKey := strings.Repeat("o", 64)
	newKey := strings.Repeat("n", 64)
	if initialized, err := database.InitializeClusterAPIKey(ctx, h.svc.serverDB, oldKey); err != nil || !initialized {
		t.Fatalf("InitializeClusterAPIKey() = %v, %v", initialized, err)
	}
	var events []string
	h.audit = func(event, actor string, _ map[string]any, success bool) {
		if success && actor == "cluster_api_key" {
			events = append(events, event)
		}
	}
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/nodes/api-key"
	request := func(method, key, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	invalid := request(http.MethodPut, oldKey, `{"key":"short"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PUT invalid cluster key: status = %d, body = %s", invalid.Code, invalid.Body.String())
	}
	replaced := request(http.MethodPut, oldKey, `{"key":"`+newKey+`"}`)
	if replaced.Code != http.StatusOK || !strings.Contains(replaced.Body.String(), `"saved": true`) || strings.Contains(replaced.Body.String(), newKey) {
		t.Fatalf("PUT replacement cluster key: status = %d, body = %s", replaced.Code, replaced.Body.String())
	}
	if ok, err := database.VerifyClusterAPIKey(ctx, h.svc.serverDB, newKey); err != nil || !ok {
		t.Fatalf("replacement cluster key verification = %v, %v", ok, err)
	}
	removed := request(http.MethodDelete, newKey, "")
	if removed.Code != http.StatusOK || !strings.Contains(removed.Body.String(), `"removed": true`) {
		t.Fatalf("DELETE cluster key: status = %d, body = %s", removed.Code, removed.Body.String())
	}
	if ok, err := database.VerifyClusterAPIKey(ctx, h.svc.serverDB, newKey); err != nil || ok {
		t.Fatalf("removed cluster key verification = %v, %v", ok, err)
	}
	if strings.Join(events, ",") != "cluster.api_key_set,cluster.api_key_removed" {
		t.Fatalf("cluster key audit events = %v", events)
	}
}

func TestAdminAPIClusterJoinTokenValidationAndReadiness(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	ctx := context.Background()
	key := strings.Repeat("j", 64)
	if initialized, err := database.InitializeClusterAPIKey(ctx, h.svc.serverDB, key); err != nil || !initialized {
		t.Fatalf("InitializeClusterAPIKey() = %v, %v", initialized, err)
	}
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/nodes/tokens"
	request := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	invalid := request(`{"hostname":"bad host"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid hostname status = %d, body = %s", invalid.Code, invalid.Body.String())
	}
	ready := request(`{"hostname":"node2.example.test"}`)
	if ready.Code != http.StatusConflict || !strings.Contains(ready.Body.String(), `"error": "cluster_not_ready"`) {
		t.Fatalf("standalone join-token request = %d, body = %s", ready.Code, ready.Body.String())
	}
	var rows int
	if err := h.svc.serverDB.QueryRow(`SELECT COUNT(*) FROM cluster_join_tokens`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("standalone token rows = %d, %v; want zero", rows, err)
	}
}

func TestAdminAPIClusterJoinRequiresTLSAndKeepsTokenUnusedUntilReady(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	ctx := context.Background()
	token, err := database.CreateClusterJoinToken(ctx, h.svc.serverDB, "node2.example.test", "", "admin", "node1")
	if err != nil {
		t.Fatalf("CreateClusterJoinToken: %v", err)
	}
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/nodes/join"
	body, err := json.Marshal(apiClusterJoinRequest{Token: token.Token, Version: "dev", Hostname: token.Hostname})
	if err != nil {
		t.Fatal(err)
	}
	request := func(tls bool) *httptest.ResponseRecorder {
		h.isHTTPS = func(*http.Request) bool { return tls }
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	if response := request(false); response.Code != http.StatusUnauthorized {
		t.Fatalf("non-TLS join status = %d, body = %s", response.Code, response.Body.String())
	}
	if response := request(true); response.Code != http.StatusConflict {
		t.Fatalf("standalone join status = %d, body = %s", response.Code, response.Body.String())
	}
	var used sql.NullString
	if err := h.svc.serverDB.QueryRow(`SELECT used_at FROM cluster_join_tokens WHERE id = ?`, token.ID).Scan(&used); err != nil || used.Valid {
		t.Fatalf("join token used before bootstrap preparation: %v, %v", used, err)
	}
}

func TestAdminAPIClusterNodesOmitsPrivateAddress(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	ctx := context.Background()
	key := strings.Repeat("n", 64)
	if _, err := database.InitializeClusterAPIKey(ctx, h.svc.serverDB, key); err != nil {
		t.Fatal(err)
	}
	if err := database.Heartbeat(ctx, h.svc.serverDB, database.Node{
		ID: "node-a", DisplayName: "Edge A", Hostname: "edge-a.example.test",
		Address: "10.0.0.7", PublicURL: "https://edge-a.example.test", AppVersion: "1.2.3", CommitHash: "abc1234",
	}); err != nil {
		t.Fatal(err)
	}
	api := jsonAPIForTest(h)
	req := httptest.NewRequest(http.MethodGet, h.config.APIBasePath()+h.config.AdminBasePath()+"/nodes", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	api.ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"display_name": "Edge A"`) || !strings.Contains(response.Body.String(), `"public_url": "https://edge-a.example.test"`) {
		t.Fatalf("GET cluster nodes = %d, %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "10.0.0.7") || strings.Contains(response.Body.String(), `"address"`) {
		t.Fatalf("GET cluster nodes disclosed a private address: %s", response.Body.String())
	}
}

func TestAdminAPIClusterNodeSettingsPersistsAndLocksNodeIDAfterJoin(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	ctx := context.Background()
	key := strings.Repeat("s", 64)
	if _, err := database.InitializeClusterAPIKey(ctx, h.svc.serverDB, key); err != nil {
		t.Fatal(err)
	}
	h.validateClusterPublicURL = func(_ context.Context, value string) error {
		if value != "https://edge.example.com" {
			return errors.New("unexpected URL")
		}
		return nil
	}
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/nodes/settings"
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	updated := request(http.MethodPatch, `{"node_id":"edge-1","display_name":"Edge One","public_url":"https://edge.example.com"}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"id": "edge-1"`) || !strings.Contains(updated.Body.String(), `"display_name": "Edge One"`) {
		t.Fatalf("PATCH node settings = %d, %s", updated.Code, updated.Body.String())
	}
	if h.config.Server.Cluster.NodeID != "edge-1" || h.config.Server.Cluster.DisplayName != "Edge One" || h.config.Server.Cluster.PublicURL != "https://edge.example.com" {
		t.Fatalf("saved cluster identity = %#v", h.config.Server.Cluster)
	}
	h.config.Server.Cluster.Enabled = true
	locked := request(http.MethodPatch, `{"node_id":"edge-2"}`)
	if locked.Code != http.StatusConflict {
		t.Fatalf("joined node ID change status = %d, body = %s", locked.Code, locked.Body.String())
	}
}

func TestAdminAPIDNSCredentialsAreWriteOnlyAndRequireCurrentPassword(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	adminAccount, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatalf("resolve Primary Admin: %v", err)
	}
	adminToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate admin token: %v", err)
	}
	if _, err := database.ExecContext(context.Background(), h.svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, ?, ?, ?, ?)`,
		string(security.OwnerAdmin), adminAccount.ID, "dns-credentials", security.HashToken(adminToken), security.TokenPrefixDisplay(adminToken), string(security.ScopeGlobal)); err != nil {
		t.Fatalf("insert admin API token: %v", err)
	}
	h.config.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	h.config.Server.Security.EncryptionKeyVersion = 1
	h.config.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	h.config.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_DNS_API_TOKEN": "existing-secret"}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/ssl/dns-credentials"
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, base, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+adminToken)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	got := request(http.MethodGet, "")
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"name": "CF_DNS_API_TOKEN"`) || !strings.Contains(got.Body.String(), `"set": true`) || strings.Contains(got.Body.String(), "existing-secret") {
		t.Fatalf("GET DNS credential status = %d, body = %s", got.Code, got.Body.String())
	}
	wrongPassword := request(http.MethodPatch, `{"credentials":{"CF_DNS_API_TOKEN":"new-secret"},"current_password":"wrong"}`)
	if wrongPassword.Code != http.StatusUnauthorized || h.config.Server.SSL.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] != "existing-secret" {
		t.Fatalf("PATCH with wrong current password = %d, credentials = %v, body = %s", wrongPassword.Code, h.config.Server.SSL.LetsEncrypt.DNSCredentials, wrongPassword.Body.String())
	}
	saved := request(http.MethodPatch, `{"credentials":{"CF_DNS_API_TOKEN":"new-secret"},"current_password":"correct horse battery staple"}`)
	if saved.Code != http.StatusOK || strings.Contains(saved.Body.String(), "new-secret") || h.config.Server.SSL.LetsEncrypt.DNSCredentials["CF_DNS_API_TOKEN"] != "new-secret" {
		t.Fatalf("PATCH DNS credentials = %d, body = %s", saved.Code, saved.Body.String())
	}
	partial := request(http.MethodPatch, `{"credentials":{"CF_DNS_API_TOKEN":null,"CF_API_EMAIL":"operator@example.com"},"current_password":"correct horse battery staple"}`)
	if partial.Code != http.StatusOK || !strings.Contains(partial.Body.String(), `"warnings"`) || !strings.Contains(partial.Body.String(), "CF_API_KEY") || strings.Contains(partial.Body.String(), "operator@example.com") {
		t.Fatalf("PATCH incomplete DNS credentials = %d, body = %s", partial.Code, partial.Body.String())
	}
	if got := h.config.Server.SSL.LetsEncrypt.DNSCredentials["CF_API_EMAIL"]; got != "operator@example.com" {
		t.Fatalf("PATCH incomplete DNS credentials stored email = %q", got)
	}
	secrets, err := os.ReadFile(filepath.Join(filepath.Dir(h.config.Path()), "secrets.yml"))
	if err != nil {
		t.Fatalf("read secrets file: %v", err)
	}
	if !strings.Contains(string(secrets), "enc:v1:") || strings.Contains(string(secrets), "new-secret") {
		t.Fatalf("DNS credentials were not encrypted: %s", secrets)
	}
	cleared := request(http.MethodPatch, `{"clear":true,"current_password":"correct horse battery staple"}`)
	if cleared.Code != http.StatusOK || len(h.config.Server.SSL.LetsEncrypt.DNSCredentials) != 0 {
		t.Fatalf("clear DNS credentials = %d, credentials = %v, body = %s", cleared.Code, h.config.Server.SSL.LetsEncrypt.DNSCredentials, cleared.Body.String())
	}
}

func TestAdminAPIRegeneratesOnlyOwnTokenAndRevealsItOnce(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	adminAccount, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatalf("resolve primary admin: %v", err)
	}
	h.config.Server.Security.Tokens.DefaultExpiry = config.Duration(24 * time.Hour)
	oldToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate admin token: %v", err)
	}
	if _, err := database.ExecContext(context.Background(), h.svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at) VALUES (?, ?, 'profile', ?, ?, ?, ?, ?)`,
		string(security.OwnerAdmin), adminAccount.ID, security.HashToken(oldToken), security.TokenPrefixDisplay(oldToken), security.TokenLast4(oldToken), string(security.ScopeGlobal), database.FormatTime(time.Now().Add(24*time.Hour))); err != nil {
		t.Fatalf("insert admin API token: %v", err)
	}
	api := jsonAPIForTest(h)
	profileURL := h.config.APIBasePath() + h.config.AdminBasePath() + "/" + adminAccount.Username + "/profile/token"
	get := func(token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, profileURL, nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		return response
	}
	masked := get(oldToken)
	wantMask := "adm_" + strings.Repeat("•", 24) + security.TokenLast4(oldToken)
	if masked.Code != http.StatusOK || !strings.Contains(masked.Body.String(), wantMask) || strings.Contains(masked.Body.String(), oldToken) {
		t.Fatalf("GET token profile: status = %d, body = %s", masked.Code, masked.Body.String())
	}
	otherAdminPath := h.config.APIBasePath() + h.config.AdminBasePath() + "/other-admin/profile/token"
	otherRequest := httptest.NewRequest(http.MethodGet, otherAdminPath, nil)
	otherRequest.Header.Set("Authorization", "Bearer "+oldToken)
	otherResponse := httptest.NewRecorder()
	api.ServeHTTP(otherResponse, otherRequest)
	if otherResponse.Code != http.StatusNotFound {
		t.Fatalf("GET another admin token profile: status = %d, body = %s", otherResponse.Code, otherResponse.Body.String())
	}

	regenerate := httptest.NewRequest(http.MethodPost, profileURL, nil)
	regenerate.Header.Set("Authorization", "Bearer "+oldToken)
	regenerated := httptest.NewRecorder()
	api.ServeHTTP(regenerated, regenerate)
	if regenerated.Code != http.StatusOK || regenerated.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("POST token regeneration: status = %d, cache-control = %q, body = %s", regenerated.Code, regenerated.Header().Get("Cache-Control"), regenerated.Body.String())
	}
	var payload struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(regenerated.Body.Bytes(), &payload); err != nil || payload.Data.Token == "" || payload.Data.Token == oldToken {
		t.Fatalf("POST token regeneration response = %s, error = %v", regenerated.Body.String(), err)
	}
	var profileExpiry any
	var profileCreated any
	if err := database.QueryRowContext(context.Background(), h.svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&profileExpiry, &profileCreated) },
		`SELECT expires_at, created_at FROM tokens WHERE owner_type = ? AND owner_id = ? AND name = 'profile'`, string(security.OwnerAdmin), adminAccount.ID); err != nil {
		t.Fatalf("read regenerated token expiry: %v", err)
	}
	if expires := database.ScanTime(profileExpiry); expires.Before(time.Now().Add(23*time.Hour)) || expires.After(time.Now().Add(25*time.Hour)) {
		t.Fatalf("regenerated token expiry = %s, want about 24 hours from now", expires)
	}
	if age := time.Since(database.ScanTime(profileCreated)); age < 0 || age > time.Minute {
		t.Fatalf("regenerated token created_at age = %s, want a recent rotation", age)
	}
	var event, actorID, targetID, ip, details string
	err = database.QueryRowContext(context.Background(), h.svc.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&event, &actorID, &targetID, &ip, &details) },
		`SELECT event, actor_id, target_id, ip_address, details FROM audit_log WHERE event = ?`, "admin.token_regenerated")
	if err != nil {
		t.Fatalf("read token regeneration audit event: %v", err)
	}
	if event != "admin.token_regenerated" || actorID != strconv.FormatInt(adminAccount.ID, 10) || targetID != actorID || ip == "" || !strings.Contains(details, adminAccount.Username) || strings.Contains(details, payload.Data.Token) {
		t.Fatalf("token regeneration audit row: event=%q actor=%q target=%q ip=%q details=%q", event, actorID, targetID, ip, details)
	}
	if response := get(oldToken); response.Code != http.StatusUnauthorized {
		t.Fatalf("old token after regeneration: status = %d, body = %s", response.Code, response.Body.String())
	}
	if response := get(payload.Data.Token); response.Code != http.StatusOK {
		t.Fatalf("new token after regeneration: status = %d, body = %s", response.Code, response.Body.String())
	}
}

func TestAdminAPITokenManagementListsRevokesAndRotates(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	adminAccount, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatalf("resolve primary admin: %v", err)
	}
	adminToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate admin token: %v", err)
	}
	if _, err := database.ExecContext(context.Background(), h.svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope) VALUES (?, ?, 'operator', ?, ?, ?, ?)`,
		string(security.OwnerAdmin), adminAccount.ID, security.HashToken(adminToken), security.TokenPrefixDisplay(adminToken), security.TokenLast4(adminToken), string(security.ScopeGlobal)); err != nil {
		t.Fatalf("insert admin API token: %v", err)
	}
	readToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate revocable token: %v", err)
	}
	revokeResult, err := database.ExecContext(context.Background(), h.svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope) VALUES (?, ?, 'revocable', ?, ?, ?, ?)`,
		string(security.OwnerAdmin), adminAccount.ID, security.HashToken(readToken), security.TokenPrefixDisplay(readToken), security.TokenLast4(readToken), string(security.ScopeRead))
	if err != nil {
		t.Fatalf("insert revocable token: %v", err)
	}
	revokeID, err := revokeResult.LastInsertId()
	if err != nil {
		t.Fatalf("get revocable token ID: %v", err)
	}
	rotateToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate token to rotate: %v", err)
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	rotateResult, err := database.ExecContext(context.Background(), h.svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at) VALUES (?, ?, 'rotate-me', ?, ?, ?, ?, ?)`,
		string(security.OwnerAdmin), adminAccount.ID, security.HashToken(rotateToken), security.TokenPrefixDisplay(rotateToken), security.TokenLast4(rotateToken), string(security.ScopeGlobal), database.FormatTime(expiresAt))
	if err != nil {
		t.Fatalf("insert token to rotate: %v", err)
	}
	rotateID, err := rotateResult.LastInsertId()
	if err != nil {
		t.Fatalf("get token to rotate ID: %v", err)
	}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/tokens"
	request := func(method, path, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	listed := request(http.MethodGet, base, adminToken)
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), adminToken) || strings.Contains(listed.Body.String(), security.HashToken(adminToken)) || !strings.Contains(listed.Body.String(), security.TokenPrefixDisplay(rotateToken)) || !strings.Contains(listed.Body.String(), `"last4": "`+security.TokenLast4(rotateToken)+`"`) {
		t.Fatalf("GET admin token list: status = %d, body = %s", listed.Code, listed.Body.String())
	}
	readOnlyRevoke := request(http.MethodDelete, base+"/"+strconv.FormatInt(revokeID, 10), readToken)
	if readOnlyRevoke.Code != http.StatusForbidden {
		t.Fatalf("DELETE with read scope: status = %d, body = %s", readOnlyRevoke.Code, readOnlyRevoke.Body.String())
	}
	revoked := request(http.MethodDelete, base+"/"+strconv.FormatInt(revokeID, 10), adminToken)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"revoked": true`) {
		t.Fatalf("DELETE token: status = %d, body = %s", revoked.Code, revoked.Body.String())
	}
	var revokedAt any
	if err := database.QueryRowContext(context.Background(), h.svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&revokedAt) }, `SELECT revoked_at FROM tokens WHERE id = ?`, revokeID); err != nil || database.ScanTime(revokedAt).IsZero() {
		t.Fatalf("revoked token timestamp = %v, error = %v", revokedAt, err)
	}
	rotated := request(http.MethodPost, base+"/"+strconv.FormatInt(rotateID, 10)+"/rotate", adminToken)
	if rotated.Code != http.StatusOK || rotated.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("POST rotate token: status = %d, headers = %#v, body = %s", rotated.Code, rotated.Header(), rotated.Body.String())
	}
	var payload struct {
		Data struct {
			Token string `json:"token"`
			ID    int64  `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &payload); err != nil || payload.Data.ID != rotateID || payload.Data.Token == "" || payload.Data.Token == rotateToken || !strings.HasPrefix(payload.Data.Token, security.PrefixAdmin) {
		t.Fatalf("POST rotate response = %s, error = %v", rotated.Body.String(), err)
	}
	var storedHash, storedLast4 string
	var storedExpiry any
	var storedCreated any
	if err := database.QueryRowContext(context.Background(), h.svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&storedHash, &storedLast4, &storedExpiry, &storedCreated) }, `SELECT token_hash, token_last4, expires_at, created_at FROM tokens WHERE id = ?`, rotateID); err != nil {
		t.Fatalf("read rotated token: %v", err)
	}
	createdAt := database.ScanTime(storedCreated)
	createdAge := time.Since(createdAt)
	if storedHash != security.HashToken(payload.Data.Token) || storedLast4 != security.TokenLast4(payload.Data.Token) || !database.ScanTime(storedExpiry).Equal(expiresAt) || createdAge < 0 || createdAge > time.Minute {
		t.Fatalf("rotated token hash/expiry/created_at = %q/%v/%v, want new hash, expiry %v, and a recent creation time", storedHash, storedExpiry, storedCreated, expiresAt)
	}
	var createdEvents, revokedEvents int
	if err := database.QueryRowContext(context.Background(), h.svc.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&createdEvents, &revokedEvents) },
		`SELECT SUM(CASE WHEN event = 'token.created' THEN 1 ELSE 0 END),
		 SUM(CASE WHEN event = 'token.revoked' THEN 1 ELSE 0 END) FROM audit_log`); err != nil {
		t.Fatalf("read token audit events: %v", err)
	}
	if createdEvents < 1 || revokedEvents < 2 {
		t.Fatalf("token audit event counts = created:%d revoked:%d", createdEvents, revokedEvents)
	}
}

func TestAdminAPILockedAccountsListsAndUnlocks(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	account, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatalf("resolve primary admin: %v", err)
	}
	policy := serverstore.LockoutPolicy{
		SoftAttempts: 1, SoftWindow: time.Minute, SoftDuration: time.Minute,
		HardAttempts: 2, HardWindow: time.Hour, HardDuration: time.Hour,
		PermanentAttempts: 3, PermanentWindow: 24 * time.Hour,
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := serverstore.New(h.svc.store.db).RecordAccountLoginFailure(context.Background(), serverstore.AccountAdmin, account.ID, policy, now); err != nil {
		t.Fatalf("record admin failure: %v", err)
	}
	locked, err := serverstore.New(h.svc.store.db).ListLockedAccounts(context.Background(), now)
	if err != nil || len(locked) != 1 {
		t.Fatalf("list locked account fixture: accounts=%#v error=%v", locked, err)
	}
	lockedUntilText := locked[0].LockedUntil.UTC().Format("02.01.2006 15:04:05 MST")
	lockedUntilISO := locked[0].LockedUntil.UTC().Format(time.RFC3339)
	h.config.Server.I18n.Enabled = true
	webRequest := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/locked-accounts", nil)
	webRequest.Host = "redxt-example.onion"
	webRequest.Header.Set("Accept-Language", "de")
	webRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	webResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(webResponse, webRequest)
	wantTimestamp := `<time datetime="` + lockedUntilISO + `">` + lockedUntilText + `</time>`
	if webResponse.Code != http.StatusOK || !strings.Contains(webResponse.Body.String(), "Gesperrte Konten") || !strings.Contains(webResponse.Body.String(), "Entsperren") || !strings.Contains(webResponse.Body.String(), wantTimestamp) {
		t.Fatalf("GET German locked-accounts page: status=%d body=%s", webResponse.Code, webResponse.Body.String())
	}
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate operator token: %v", err)
	}
	h.config.Server.Token = operatorToken
	var unlockedEvent string
	h.securityEvent = func(event string, _ map[string]any) { unlockedEvent = event }
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/locked-accounts"
	request := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+operatorToken)
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	listed := request(http.MethodGet, base+"?page=1&limit=1")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"kind": "admin"`) || !strings.Contains(listed.Body.String(), `"id": `+strconv.FormatInt(account.ID, 10)) || !strings.Contains(listed.Body.String(), `"pagination"`) || !strings.Contains(listed.Body.String(), `"total": 1`) {
		t.Fatalf("GET locked accounts: status = %d, body = %s", listed.Code, listed.Body.String())
	}
	unlocked := request(http.MethodDelete, base+"/admin/"+strconv.FormatInt(account.ID, 10))
	if unlocked.Code != http.StatusOK || !strings.Contains(unlocked.Body.String(), `"unlocked": true`) {
		t.Fatalf("DELETE locked account: status = %d, body = %s", unlocked.Code, unlocked.Body.String())
	}
	if unlockedEvent != "security.account_unlocked" {
		t.Fatalf("unlock security event = %q", unlockedEvent)
	}
	admin, err := svc.store.AdminByID(context.Background(), account.ID)
	if err != nil {
		t.Fatalf("reload unlocked admin: %v", err)
	}
	if admin.FailedLogins != 0 || !admin.LockedUntil.IsZero() || admin.PermanentlyLocked {
		t.Fatalf("admin lockout state after API unlock = %+v", admin)
	}
}

func TestAdminProfileTokenIssueAndTokenPageDoesNotCreate(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	admin, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatalf("resolve created admin session: %v", err)
	}
	base := h.config.AdminBasePath()
	mux := h.Web()
	page := httptest.NewRequest(http.MethodGet, base+"/security/tokens", nil)
	page.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	pageResponse := httptest.NewRecorder()
	mux.ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || strings.Contains(pageResponse.Body.String(), "create-admin-token-heading") || strings.Contains(pageResponse.Body.String(), "name=\"expiration\"") {
		t.Fatalf("GET admin tokens page: status = %d, body = %s", pageResponse.Code, pageResponse.Body.String())
	}

	csrf := "admin-token-csrf"
	create := httptest.NewRequest(http.MethodPost, base+"/security/tokens", strings.NewReader("csrf_token="+csrf))
	create.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	create.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	create.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	created := httptest.NewRecorder()
	mux.ServeHTTP(created, create)
	if created.Code != http.StatusNotFound {
		t.Fatalf("POST create admin token route: status = %d, want 404", created.Code)
	}
	form := url.Values{"csrf_token": {csrf}, "current_password": {"correct horse battery staple"}}
	issue := httptest.NewRequest(http.MethodPost, base+"/site-manager/profile/token", strings.NewReader(form.Encode()))
	issue.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	issue.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	issue.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	issued := httptest.NewRecorder()
	mux.ServeHTTP(issued, issue)
	if issued.Code != http.StatusSeeOther || issued.Header().Get("Location") != base+"/site-manager/profile?token_issued=1" {
		t.Fatalf("POST profile token: status = %d, headers = %#v body=%s", issued.Code, issued.Header(), issued.Body.String())
	}
	profileCookie := issued.Result().Cookies()
	if len(profileCookie) == 0 {
		t.Fatal("profile token redirect did not issue its one-time view cookie")
	}
	headRequest := httptest.NewRequest(http.MethodHead, issued.Header().Get("Location"), nil)
	headRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	headRequest.AddCookie(profileCookie[0])
	headResponse := httptest.NewRecorder()
	if view := h.takeAdminProfileTokenView(headResponse, headRequest, admin.ID); view.token == "" {
		t.Fatal("HEAD representation lost the pending profile token")
	}
	if len(headResponse.Result().Cookies()) != 0 {
		t.Fatalf("HEAD changed profile-token view cookies: %v", headResponse.Result().Cookies())
	}
	viewRequest := httptest.NewRequest(http.MethodGet, issued.Header().Get("Location"), nil)
	viewRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	viewRequest.AddCookie(profileCookie[0])
	view := httptest.NewRecorder()
	mux.ServeHTTP(view, viewRequest)
	if view.Code != http.StatusOK || view.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET one-time profile token: status=%d headers=%#v", view.Code, view.Header())
	}
	const tokenMarker = `<p class="api-token long-string">`
	start := strings.Index(view.Body.String(), tokenMarker)
	if start < 0 {
		t.Fatal("profile page omitted one-time token")
	}
	start += len(tokenMarker)
	end := strings.Index(view.Body.String()[start:], "</p>")
	if end < 0 {
		t.Fatal("profile page omitted token close tag")
	}
	secret := view.Body.String()[start : start+end]
	if !strings.HasPrefix(secret, "adm_") || strings.Count(view.Body.String(), secret) != 1 {
		t.Fatal("one-time profile token output is invalid")
	}
	var tokenID int64
	var storedHash, storedScope string
	var expiresCell any
	err = database.QueryRowContext(context.Background(), h.svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&tokenID, &storedHash, &storedScope, &expiresCell) },
		`SELECT id, token_hash, scope, expires_at FROM tokens WHERE owner_type = ? AND owner_id = ? AND name = ?`,
		string(security.OwnerAdmin), admin.ID, "profile")
	if err != nil {
		t.Fatalf("read created admin token: %v", err)
	}
	if storedHash != security.HashToken(secret) || storedScope != string(security.ScopeGlobal) || !database.ScanTime(expiresCell).IsZero() {
		t.Fatalf("stored admin token hash/scope/expiration = %q/%q/%v", storedHash, storedScope, expiresCell)
	}
	h.config.Server.Security.Tokens.RotationReminder = config.Duration(time.Hour)
	if _, err := database.ExecContext(context.Background(), h.svc.store.db, database.TimeoutWrite,
		`UPDATE tokens SET created_at = ? WHERE id = ?`, database.FormatTime(time.Now().Add(-2*time.Hour)), tokenID); err != nil {
		t.Fatalf("age admin token for rotation reminder: %v", err)
	}
	tokenData, err := h.adminTokensData(context.Background(), admin.ID)
	if err != nil {
		t.Fatalf("load admin token list data: %v", err)
	}
	rotationDue := false
	for _, row := range tokenData.Tokens {
		if row.ID == tokenID {
			rotationDue = row.RotationDue
		}
	}
	if !rotationDue {
		t.Fatal("admin token page did not mark a token due for rotation")
	}
	listed := httptest.NewRequest(http.MethodGet, base+"/security/tokens", nil)
	listed.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	listedResponse := httptest.NewRecorder()
	mux.ServeHTTP(listedResponse, listed)
	wantMask := "adm_" + strings.Repeat("•", 24) + security.TokenLast4(secret)
	if listedResponse.Code != http.StatusOK || strings.Contains(listedResponse.Body.String(), secret) || !strings.Contains(listedResponse.Body.String(), wantMask) {
		t.Fatalf("GET token list did not expose only the prefix: status = %d", listedResponse.Code)
	}

	revokeForm := url.Values{"csrf_token": {csrf}}
	revoke := httptest.NewRequest(http.MethodPost, base+"/security/tokens/"+strconv.FormatInt(tokenID, 10)+"/revoke", strings.NewReader(revokeForm.Encode()))
	revoke.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revoke.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	revoke.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	revoked := httptest.NewRecorder()
	mux.ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusSeeOther || revoked.Header().Get("Location") != base+"/security/tokens?revoked=1" {
		t.Fatalf("POST revoke admin token: status = %d, location = %q, body = %s", revoked.Code, revoked.Header().Get("Location"), revoked.Body.String())
	}
	var revokedAt any
	err = database.QueryRowContext(context.Background(), h.svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&revokedAt) }, `SELECT revoked_at FROM tokens WHERE id = ?`, tokenID)
	if err != nil || database.ScanTime(revokedAt).IsZero() {
		t.Fatalf("admin token revocation timestamp = %v, error = %v", revokedAt, err)
	}
	var revokedEvent int
	if err := database.QueryRowContext(context.Background(), h.svc.serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&revokedEvent) },
		`SELECT SUM(CASE WHEN event = 'token.revoked' THEN 1 ELSE 0 END) FROM audit_log`); err != nil {
		t.Fatalf("read token audit events: %v", err)
	}
	if revokedEvent != 1 {
		t.Fatalf("token revoke audit count = %d", revokedEvent)
	}
}

func TestAdminProfileAdoptsOwnedTokenAndRevokesPreviousProfile(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	admin, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatal(err)
	}
	store := serverstore.New(h.svc.store.db)
	oldSecret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	old, err := store.CreateToken(context.Background(), model.Token{OwnerType: string(security.OwnerAdmin), OwnerID: admin.ID, Name: "profile", Hash: security.HashToken(oldSecret), Prefix: security.TokenPrefixDisplay(oldSecret), Last4: security.TokenLast4(oldSecret), Scope: string(security.ScopeRead)})
	if err != nil {
		t.Fatal(err)
	}
	existing, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	adopted, err := store.CreateToken(context.Background(), model.Token{OwnerType: string(security.OwnerAdmin), OwnerID: admin.ID, Name: "legacy", Hash: security.HashToken(existing), Prefix: security.TokenPrefixDisplay(existing), Last4: security.TokenLast4(existing), Scope: string(security.ScopeReadWrite)})
	if err != nil {
		t.Fatal(err)
	}
	csrf := "profile-token-csrf"
	form := url.Values{"csrf_token": {csrf}, "existing_token": {existing}, "current_password": {"correct horse battery staple"}}
	request := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/site-manager/profile/token/existing", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || strings.Contains(response.Body.String(), existing) {
		t.Fatalf("adopt token: status=%d body=%s", response.Code, response.Body.String())
	}
	var name, storedHash string
	if err := database.QueryRowContext(context.Background(), h.svc.store.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&name, &storedHash) }, `SELECT name, token_hash FROM tokens WHERE id = ?`, adopted.ID); err != nil {
		t.Fatal(err)
	}
	if name != "profile" || storedHash != security.HashToken(existing) {
		t.Fatalf("adopted token name/hash = %q/%q", name, storedHash)
	}
	previous, err := store.TokenByID(context.Background(), old.ID)
	if err != nil || previous.RevokedAt.IsZero() || previous.Name != "revoked-profile-"+strconv.FormatInt(old.ID, 10) {
		t.Fatalf("previous profile token state = %+v, error=%v", previous, err)
	}
}

func TestAdminTokenExpirationPolicy(t *testing.T) {
	now := time.Date(2026, time.January, 2, 3, 4, 0, 0, time.UTC)
	policy := config.SecurityTokens{
		DefaultExpiry: config.Duration(30 * 24 * time.Hour),
		MaxExpiry:     config.Duration(365 * 24 * time.Hour),
	}
	if got, err := adminTokenExpiration("default", "", now, policy); err != nil || !got.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("default expiry = %s, error = %v", got, err)
	}
	if got, err := adminTokenExpiration("never", "", now, policy); err != nil || !got.IsZero() {
		t.Fatalf("never expiry = %s, error = %v", got, err)
	}
	if got, err := adminTokenExpiration("1m", "", now, policy); err != nil || !got.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("one-month expiry = %s, error = %v", got, err)
	}
	policy.MaxExpiry = config.Duration(10 * 24 * time.Hour)
	if _, err := adminTokenExpiration("1m", "", now, policy); err == nil {
		t.Fatal("one-month expiry exceeded the configured maximum without an error")
	}
}

func TestSaveAdminSettings(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, token)
	form := url.Values{"pxe_max_upload_bytes": {"16MB"}}
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/settings", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec := httptest.NewRecorder()
	h.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != h.config.AdminBasePath()+"/settings?saved=1" {
		t.Fatalf("POST settings: status = %d, location = %q", rec.Code, rec.Header().Get("Location"))
	}
	if h.config.Server.PXE.MaxUploadBytes != config.ByteSize(16<<20) {
		t.Fatal("POST settings did not update the live configuration")
	}
}

func TestAdminCanEditMCPHelpProjectContent(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	path := h.config.AdminBasePath() + "/pages/help"
	session := &http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken}

	page := httptest.NewRequest(http.MethodGet, path, nil)
	page.AddCookie(session)
	pageRec := httptest.NewRecorder()
	h.Web().ServeHTTP(pageRec, page)
	if pageRec.Code != http.StatusOK || !strings.Contains(pageRec.Body.String(), h.config.Server.Pages.Help.MCP) {
		t.Fatalf("GET Pages → Help: status=%d body=%s", pageRec.Code, pageRec.Body.String())
	}

	content := "## DNS zone workflows\n\nUse orgs.zones.list to inspect zones."
	form := url.Values{"mcp": {content}}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(session)
	rec := httptest.NewRecorder()
	h.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != path+"?saved=1" {
		t.Fatalf("POST Pages → Help: status=%d location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if h.config.Server.Pages.Help.MCP != content {
		t.Fatalf("live MCP help = %q, want %q", h.config.Server.Pages.Help.MCP, content)
	}
	persisted, err := os.ReadFile(h.config.Path())
	if err != nil || !strings.Contains(string(persisted), "orgs.zones.list") {
		t.Fatalf("persisted pages area = %q, error=%v", persisted, err)
	}

	empty := httptest.NewRequest(http.MethodPost, path, strings.NewReader("mcp="))
	empty.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	empty.AddCookie(session)
	emptyRec := httptest.NewRecorder()
	h.Web().ServeHTTP(emptyRec, empty)
	if emptyRec.Code != http.StatusBadRequest || h.config.Server.Pages.Help.MCP != content {
		t.Fatalf("empty MCP help update: status=%d, content=%q", emptyRec.Code, h.config.Server.Pages.Help.MCP)
	}
}

func TestAdminCanEditPublicHelpContentWithoutChangingMCPGuide(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	path := h.config.AdminBasePath() + "/pages/help"
	session := &http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken}
	mcpBefore := h.config.Server.Pages.Help.MCP
	content := "## DNS operations\n\nUse `dig` to query the configured resolver."
	form := url.Values{"content": {content}, "mcp": {mcpBefore}}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(session)
	rec := httptest.NewRecorder()
	h.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || h.config.Server.Pages.Help.Content != content || h.config.Server.Pages.Help.MCP != mcpBefore {
		t.Fatalf("save public Help content: status=%d content=%q mcp_changed=%t", rec.Code, h.config.Server.Pages.Help.Content, h.config.Server.Pages.Help.MCP != mcpBefore)
	}
}

func TestAdminPageEditorsSavePreviewAndReset(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	sessionToken := createAdmin(t, svc, setupToken)
	web := h.Web()
	session := &http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken}
	editorsPath := h.config.AdminBasePath() + "/pages"
	get := httptest.NewRequest(http.MethodGet, editorsPath+"?lang=de", nil)
	get.AddCookie(session)
	getRec := httptest.NewRecorder()
	web.ServeHTTP(getRec, get)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "page-body-about") || !strings.Contains(getRec.Body.String(), "page-body-footer") {
		t.Fatalf("GET page editors: status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	for _, label := range []string{"Vorschau des Datenszenarios mit Verkauf", "Daten werden nicht verkauft", "Daten werden verkauft"} {
		if !strings.Contains(getRec.Body.String(), label) {
			t.Errorf("German page editor is missing %q", label)
		}
	}
	for _, label := range []string{"Privacy preview scenario", "Data not sold", "Data sold"} {
		if strings.Contains(getRec.Body.String(), label) {
			t.Errorf("German page editor still contains English label %q", label)
		}
	}
	post := func(path, values string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(session)
		rec := httptest.NewRecorder()
		web.ServeHTTP(rec, req)
		return rec
	}
	save := post(h.config.AdminBasePath()+"/pages/about", "format=md&body=%23+Operator+about")
	if save.Code != http.StatusSeeOther || h.config.Server.Branding.Content["about"].Body.Text != "# Operator about" {
		t.Fatalf("save About: status=%d body=%s content=%+v", save.Code, save.Body.String(), h.config.Server.Branding.Content["about"])
	}
	preview := post(h.config.AdminBasePath()+"/pages/about/preview", "format=md&body=%23+Preview%0A%0A%3Cscript%3Ealert%281%29%3C%2Fscript%3E")
	if preview.Code != http.StatusOK || strings.Contains(preview.Body.String(), "<script>") || !strings.Contains(preview.Body.String(), "<h3>Preview</h3>") {
		t.Fatalf("preview About: status=%d body=%s", preview.Code, preview.Body.String())
	}
	privacyPreview := post(h.config.AdminBasePath()+"/pages/privacy/preview", "format=md&body=Operator+privacy+preview&sold_preview=sold")
	if privacyPreview.Code != http.StatusOK || !strings.Contains(privacyPreview.Body.String(), "Data We Collect") || !strings.Contains(privacyPreview.Body.String(), "Operator privacy preview") || !strings.Contains(privacyPreview.Body.String(), "Third-party sharing:") || !strings.Contains(privacyPreview.Body.String(), `id="ccpa-opt-out"`) {
		t.Fatalf("preview full Privacy page: status=%d body=%s", privacyPreview.Code, privacyPreview.Body.String())
	}
	reset := post(h.config.AdminBasePath()+"/pages/about/reset", "")
	if reset.Code != http.StatusSeeOther {
		t.Fatalf("reset About: status=%d body=%s", reset.Code, reset.Body.String())
	}
	if _, exists := h.config.Server.Branding.Content["about"]; exists {
		t.Fatal("About override remained after reset")
	}
}

func TestAdminPrivacySettingsRenderSaveAndValidate(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	sessionToken := createAdmin(t, svc, setupToken)
	web := h.Web()
	session := &http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken}
	path := h.config.AdminBasePath() + "/privacy"

	get := httptest.NewRequest(http.MethodGet, path, nil)
	get.AddCookie(session)
	getRec := httptest.NewRecorder()
	web.ServeHTTP(getRec, get)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET privacy settings: status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	for _, want := range []string{"Data policies", "name=\"data_sold\"", "Stored on this server: yes (read-only)", "name=\"sharing\"", "name=\"services\"", "name=\"retention_period\"", "name=\"privacy.consent.message_sold\" rows=\"4\" disabled", "name=\"operator_privacy_content\"", "name=\"cookie_preferences_enabled\"", "name=\"cookie_analytics_enabled\"", "Preview full Privacy page"} {
		if !strings.Contains(getRec.Body.String(), want) {
			t.Errorf("GET privacy settings: missing %q", want)
		}
	}
	for _, obsolete := range []string{`name="cookie_essential"`, `name="cookie_preferences"`, `name="cookie_analytics"`, `name="cookie_analytics_not_sold"`, `name="cookie_analytics_sold"`} {
		if strings.Contains(getRec.Body.String(), obsolete) {
			t.Errorf("GET privacy settings includes obsolete configured cookie description %q", obsolete)
		}
	}
	german := httptest.NewRequest(http.MethodGet, path+"?lang=de", nil)
	german.AddCookie(session)
	germanRec := httptest.NewRecorder()
	web.ServeHTTP(germanRec, german)
	for _, want := range []string{"Datenschutzeinstellungen", "Datenrichtlinien", "Einwilligungshinweis", "Zusätzlicher Text"} {
		if germanRec.Code != http.StatusOK || !strings.Contains(germanRec.Body.String(), want) {
			t.Errorf("German privacy settings page missing %q: status=%d", want, germanRec.Code)
		}
	}
	if strings.Contains(germanRec.Body.String(), "Data policies") {
		t.Fatal("German privacy settings page contains English built-in labels")
	}

	post := func(postPath string, values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, postPath, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(session)
		rec := httptest.NewRecorder()
		web.ServeHTTP(rec, req)
		return rec
	}
	valid := url.Values{
		"data_sold": {"on"}, "sharing": {"support|when requested|account email"},
		"services":         {"Metrics|Aggregate usage|page views|https://metrics.example.test/privacy"},
		"retention_period": {"Keep data while the account is active."},
		"retention_export": {"on"}, "retention_deletion": {"on"},
		"consent_show": {"on"}, "consent_show_preferences": {"on"},
		"consent_preferences_text":     {"Manage choices"},
		"consent_message":              {"Optional cookies require consent."},
		"privacy.consent.message_sold": {"Some data may be shared."},
		"policy_text":                  {"Cookie policy"}, "policy_url": {"/server/privacy"}, "policy_version": {"2"},
		"button_accept": {"Accept"}, "button_decline": {"Decline"},
		"cookie_preferences_enabled": {"on"}, "cookie_analytics_enabled": {"on"},
		"operator_privacy_content": {"Additional privacy details."}, "sold_preview": {"sold"},
	}
	saved := post(path, valid)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != path+"?saved=1" {
		t.Fatalf("POST privacy settings: status=%d location=%q body=%s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	savedPage := httptest.NewRequest(http.MethodGet, path+"?saved=1&lang=de", nil)
	savedPage.AddCookie(session)
	savedPageRec := httptest.NewRecorder()
	web.ServeHTTP(savedPageRec, savedPage)
	if savedPageRec.Code != http.StatusOK || !strings.Contains(savedPageRec.Body.String(), "Datenschutzeinstellungen gespeichert.") {
		t.Fatalf("German privacy settings saved notice: status=%d body=%s", savedPageRec.Code, savedPageRec.Body.String())
	}
	privacy := h.config.Server.Privacy
	if !privacy.Data.Sold || !privacy.Data.StoredOnServer || len(privacy.Data.Sharing) != 1 || privacy.Data.Sharing[0].Condition != "support" || len(privacy.ThirdParty.Services) != 1 || privacy.ThirdParty.Services[0].Name != "Metrics" || privacy.Consent.MessageIfSold != "Some data may be shared." || h.config.Server.Branding.Content["privacy"].Body.Text != "Additional privacy details." {
		t.Fatalf("saved privacy settings = %+v", privacy)
	}
	preview := post(path+"/preview", valid)
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "Data We Collect") || !strings.Contains(preview.Body.String(), "Additional privacy details.") || !strings.Contains(preview.Body.String(), "consent-banner") || !strings.Contains(preview.Body.String(), "Some data may be shared.") || !strings.Contains(preview.Body.String(), `id="ccpa-opt-out"`) || !strings.Contains(preview.Body.String(), `type="button" disabled>Accept optional cookies`) {
		t.Fatalf("preview full Privacy from settings: status=%d body=%s", preview.Code, preview.Body.String())
	}

	invalid := valid.Clone()
	invalid.Set("policy_url", "javascript:alert(1)")
	bad := post(path, invalid)
	if bad.Code != http.StatusBadRequest || h.config.Server.Privacy.Consent.PolicyURL != "/server/privacy" {
		t.Fatalf("invalid privacy URL: status=%d configured_url=%q", bad.Code, h.config.Server.Privacy.Consent.PolicyURL)
	}
}

func TestAdminAppearancePersistsTheme(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, token)
	form := url.Values{"theme": {"light"}, "return_to": {h.config.AdminBasePath() + "/settings"}}
	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/appearance", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec := httptest.NewRecorder()
	h.Web().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != h.config.AdminBasePath()+"/settings" {
		t.Fatalf("POST appearance: status = %d, location = %q", rec.Code, rec.Header().Get("Location"))
	}
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == "admin_theme" {
			if cookie.Value != "light" || cookie.Path != h.config.AdminBasePath() {
				t.Fatalf("theme cookie = %#v", cookie)
			}
			return
		}
	}
	t.Fatal("POST appearance: theme cookie missing")
}

func TestAdminPreferencesArePrivateAndPersisted(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, token)
	path := h.config.AdminBasePath() + "/site-manager/preferences"
	mux := h.Web()

	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET preferences: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	for _, want := range []string{"Appearance preferences", "name=\"font_size\"", "name=\"date_format\"", "name=\"time_format\"", "<option value=\"auto\" selected>Auto</option>"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("GET preferences: response missing %q", want)
		}
	}

	form := url.Values{
		"theme": {"light"}, "font_size": {"large"}, "reduce_motion": {"1"},
		"date_format": {"MM/DD/YYYY"}, "time_format": {"12h"},
	}
	req = httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != path+"?saved=1" {
		t.Fatalf("POST preferences: status = %d, location = %q", rec.Code, rec.Header().Get("Location"))
	}

	current, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatalf("CurrentAdmin: %v", err)
	}
	prefs, err := svc.Preferences(context.Background(), current.ID)
	if err != nil {
		t.Fatalf("Preferences: %v", err)
	}
	if prefs.Theme != "light" || prefs.FontSize != "large" || !prefs.ReduceMotion || prefs.DateFormat != "MM/DD/YYYY" || prefs.TimeFormat != "12h" {
		t.Fatalf("Preferences = %#v, want submitted appearance settings", prefs)
	}

	autoForm := url.Values{
		"theme": {"light"}, "font_size": {"large"},
		"date_format": {"auto"}, "time_format": {"auto"},
	}
	req = httptest.NewRequest(http.MethodPost, path, strings.NewReader(autoForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST automatic date/time preferences: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	prefs, err = svc.Preferences(context.Background(), current.ID)
	if err != nil || prefs.DateFormat != "auto" || prefs.TimeFormat != "auto" {
		t.Fatalf("automatic date/time preferences = %#v, error = %v", prefs, err)
	}

	req = httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/other/preferences", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET another admin's preferences: status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestAdminNotificationPreferencesWebAndBearerAPI(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	admin, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatal(err)
	}
	path := h.config.AdminBasePath() + "/" + admin.Username + "/notifications/preferences"
	web := h.Web()
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	page := httptest.NewRecorder()
	web.ServeHTTP(page, request)
	if page.Code != http.StatusOK {
		t.Fatalf("GET admin notification preferences: %d %s", page.Code, page.Body.String())
	}
	for _, want := range []string{"New login", `name="webui.login_alert"`, `name="email.password_changed"`, `name="webui.backup_complete"`} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("preferences page missing %q", want)
		}
	}
	if !strings.Contains(page.Body.String(), `name="webui.login_alert" value="true" checked disabled`) {
		t.Fatal("required security preference is not rendered checked and locked")
	}

	form := url.Values{"webui.backup_complete": {"true"}, "email.backup_complete": {"true"}}
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	response := httptest.NewRecorder()
	web.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != path+"?saved=1" {
		t.Fatalf("POST admin notification preferences: %d %q %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	prefs, err := svc.NotificationPreferences(context.Background(), admin.ID, h.config.Server.Notifications.Email.Events)
	if err != nil {
		t.Fatal(err)
	}
	if !prefs.WebUI["login_alert"] || !prefs.Email["password_changed"] || !prefs.WebUI["backup_complete"] || !prefs.Email["backup_complete"] {
		t.Fatalf("saved preferences = %#v", prefs)
	}

	secret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serverstore.New(svc.store.db).CreateToken(context.Background(), model.Token{
		OwnerType: string(security.OwnerAdmin), OwnerID: admin.ID, Name: "notification-preferences",
		Hash: security.HashToken(secret), Prefix: security.TokenPrefixDisplay(secret), Last4: security.TokenLast4(secret), Scope: string(security.ScopeGlobal),
	}); err != nil {
		t.Fatal(err)
	}
	apiPath := h.config.APIBasePath() + "/server/" + strings.TrimPrefix(h.config.AdminBasePath(), "/server/") + "/" + admin.Username + "/notifications/preferences"
	api := h.API(nil)
	request = httptest.NewRequest(http.MethodPatch, apiPath, strings.NewReader(`{"webui":{"backup_complete":false}}`))
	request.Header.Set("Authorization", "Bearer "+secret)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("PATCH admin notification preferences: %d %s", response.Code, response.Body.String())
	}
	prefs, err = svc.NotificationPreferences(context.Background(), admin.ID, h.config.Server.Notifications.Email.Events)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.WebUI["backup_complete"] || !prefs.Email["backup_complete"] || !prefs.WebUI["login_alert"] {
		t.Fatalf("PATCH preferences = %#v", prefs)
	}
}

func TestSchedulerPageUpdatesAndRunsTasks(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	session := createAdmin(t, svc, token)
	calls := make(chan struct{}, 1)
	manager := scheduler.New(svc.serverDB, "test-node", time.UTC, time.Hour, nil, nil)
	if err := manager.Register(scheduler.Task{
		Name: "backup_daily", Schedule: "0 2 * * *", Enabled: true,
		Run: func(context.Context) error { calls <- struct{}{}; return nil },
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := manager.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = manager.Stop(context.Background()) })
	h.scheduler = func() *scheduler.Scheduler { return manager }
	h.config.Server.I18n.Enabled = true
	tasks, err := manager.Tasks(context.Background())
	if err != nil || len(tasks) != 1 || tasks[0].NextRunAt == nil {
		t.Fatalf("scheduler next-run fixture: tasks=%+v err=%v", tasks, err)
	}
	nextRunText := tasks[0].NextRunAt.UTC().Format("02.01.2006 15:04:05 MST")
	nextRunISO := tasks[0].NextRunAt.UTC().Format(time.RFC3339)
	mux := h.Web()

	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/scheduler", nil)
	req.Host = "redxt-example.onion"
	req.Header.Set("Accept-Language", "de")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET scheduler: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	for _, want := range []string{"Geplante Aufgaben", "backup_daily", `name="scheduler.backup_daily.schedule"`, "/scheduler/backup_daily/run", "/scheduler/backup_daily/disable", `<time datetime="` + nextRunISO + `">` + nextRunText + `</time>`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("GET scheduler: response missing %q", want)
		}
	}

	form := url.Values{"scheduler.backup_daily.schedule": {"0 3 * * *"}}
	req = httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/scheduler/backup_daily", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "result=saved") {
		t.Fatalf("POST scheduler update: status = %d, location = %q, body = %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/scheduler/backup_daily/disable", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST scheduler disable: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	tasks, err = manager.Tasks(context.Background())
	if err != nil || len(tasks) != 1 || tasks[0].Enabled {
		t.Fatalf("scheduler task after disable: tasks=%+v err=%v", tasks, err)
	}
	req = httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/scheduler/backup_daily/enable", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST scheduler enable: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/scheduler/backup_daily/run", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "result=started") {
		t.Fatalf("POST scheduler run: status = %d, location = %q, body = %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	select {
	case <-calls:
	case <-time.After(time.Second):
		t.Fatal("manual scheduler run did not execute")
	}
}

func TestAdminUnknownPathDoesNotRenderDashboard(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	mux := h.Web()

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/unknown", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("unknown path without session: status = %d, location = %q", rec.Code, rec.Header().Get("Location"))
	}

	sessionToken := createAdmin(t, svc, token)
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/unknown", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path with session: status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestLogoutClearsSessionAndRedirects(t *testing.T) {
	h, svc, token := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, token)
	mux := h.Web()

	req := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/logout", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	req.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: "pre-logout-token"})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("logout: status = %d, want %d", rec.Code, http.StatusSeeOther)
	}
	if got := rec.Header().Get("Location"); got != "/server/auth/login" {
		t.Fatalf("logout: Location = %q, want %q", got, "/server/auth/login")
	}

	if _, err := svc.CurrentAdmin(context.Background(), sessionToken); err == nil {
		t.Fatal("logout: session token still valid after logout")
	}

	var cleared *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName(h.config) {
			cleared = c
		}
	}
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatal("logout: expected the session cookie to be cleared")
	}
	rotated := false
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == middleware.DefaultCSRFCookie && cookie.Value != "pre-logout-token" {
			rotated = true
		}
	}
	if !rotated {
		t.Fatal("logout: CSRF token was not rotated")
	}
}

func TestWebPrefixes(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	want := h.config.AdminBasePath() + "/"
	got := h.WebPrefixes()
	if len(got) != 1 || got[0] != want {
		t.Fatalf("WebPrefixes = %v, want [%q]", got, want)
	}
}
