package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestAdminAPINegotiationTextSuffixAndAccept(t *testing.T) {
	handler := negotiateAPI(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"message":"Updated successfully","data":{"zeta":2,"alpha":1}}`))
	}), nil)
	for _, test := range []struct {
		name   string
		path   string
		accept string
		want   string
	}{
		{name: "explicit text", path: "/api/v1/server/administration/ssl", accept: "text/plain", want: "OK: Updated successfully\nzeta: 2\nalpha: 1\n"},
		{name: "suffix beats json", path: "/api/v1/server/administration/ssl.txt", accept: "application/json", want: "OK: Updated successfully\nzeta: 2\nalpha: 1\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", test.accept)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") {
				t.Fatalf("response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			if got := response.Body.String(); got != test.want {
				t.Fatalf("text body = %q, want %q", got, test.want)
			}
		})
	}
}

func TestAdminAPINegotiationPreservesBinaryAndRejectsTxtDownload(t *testing.T) {
	calls := 0
	handler := negotiateAPI(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte{0, 1, 2, 255})
	}), nil)

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup/a/download", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/octet-stream" || response.Body.String() != string([]byte{0, 1, 2, 255}) {
		t.Fatalf("binary response = %d %q %v", response.Code, response.Header().Get("Content-Type"), response.Body.Bytes())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup/a/download.txt", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") || !strings.HasPrefix(response.Body.String(), "ERROR: NOT_FOUND:") {
		t.Fatalf("binary .txt response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	if calls != 1 {
		t.Fatalf("downloader called %d times, want 1", calls)
	}
}

func TestAdminAPITextErrorsKeepStatus(t *testing.T) {
	handler := negotiateAPI(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"ok":false,"error":"NOT_FOUND","message":"Resource not found"}`))
	}), nil)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/missing", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || response.Body.String() != "ERROR: NOT_FOUND: Resource not found\n" {
		t.Fatalf("text error = %d %q", response.Code, response.Body.String())
	}
}

func TestAdminAPITextBinarySuffixStillAuthenticates(t *testing.T) {
	called := false
	handler := negotiateAPI(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
	}), func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":"UNAUTHORIZED","message":"Authentication required"}`))
		return false
	})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/backup/a/download.txt", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if called || response.Code != http.StatusUnauthorized || response.Body.String() != "ERROR: UNAUTHORIZED: Authentication required\n" || response.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("unauthenticated binary .txt = called:%t status:%d header:%q body:%q", called, response.Code, response.Header().Get("WWW-Authenticate"), response.Body.String())
	}
}

func TestAdminAPITextDefaultMessageFollowsHTTPMethod(t *testing.T) {
	body := []byte(`{"ok":true,"data":null}`)
	for _, test := range []struct {
		method string
		want   string
	}{
		{method: http.MethodGet, want: "OK: Retrieved successfully\n"},
		{method: http.MethodPost, want: "OK: Created successfully\n"},
		{method: http.MethodPatch, want: "OK: Updated successfully\n"},
		{method: http.MethodDelete, want: "OK: Deleted successfully\n"},
	} {
		if got := string(serializeAdminAPIText(http.StatusOK, test.method, body)); got != test.want {
			t.Errorf("%s text = %q, want %q", test.method, got, test.want)
		}
	}
}

func TestAdminAPIProfileUpdatesOwnUsernameAndPGPPublicKey(t *testing.T) {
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
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, 'profile', ?, ?, ?)`,
		string(security.OwnerAdmin), adminAccount.ID, security.HashToken(adminToken), security.TokenPrefixDisplay(adminToken), string(security.ScopeGlobal)); err != nil {
		t.Fatalf("insert admin API token: %v", err)
	}
	api := jsonAPIForTest(h)
	profileURL := h.config.APIBasePath() + h.config.AdminBasePath() + "/" + adminAccount.Username + "/profile"
	get := httptest.NewRequest(http.MethodGet, profileURL, nil)
	get.Header.Set("Authorization", "Bearer "+adminToken)
	got := httptest.NewRecorder()
	api.ServeHTTP(got, get)
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"pgp_public_key": ""`) {
		t.Fatalf("GET own admin profile: status = %d, body = %s", got.Code, got.Body.String())
	}

	invalid := httptest.NewRequest(http.MethodPatch, profileURL, strings.NewReader(`{"username":"settings"}`))
	invalid.Header.Set("Authorization", "Bearer "+adminToken)
	invalid.Header.Set("Content-Type", "application/json")
	invalidResponse := httptest.NewRecorder()
	api.ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code == http.StatusOK {
		t.Fatalf("reserved admin name was accepted: %s", invalidResponse.Body.String())
	}

	newUsername := "site-manager-2"
	patch := httptest.NewRequest(http.MethodPatch, profileURL, strings.NewReader(`{"username":"`+newUsername+`","pgp_public_key":""}`))
	patch.Header.Set("Authorization", "Bearer "+adminToken)
	patch.Header.Set("Content-Type", "application/json")
	patch.Header.Set("Accept", "text/plain")
	updated := httptest.NewRecorder()
	api.ServeHTTP(updated, patch)
	if updated.Code != http.StatusOK || updated.Body.String() != "OK: Updated successfully\nusername: "+newUsername+"\npgp_public_key_configured: false\n" {
		t.Fatalf("PATCH own admin profile: status = %d, body = %q", updated.Code, updated.Body.String())
	}
	profileURL = h.config.APIBasePath() + h.config.AdminBasePath() + "/" + newUsername + "/profile"
	get = httptest.NewRequest(http.MethodGet, profileURL, nil)
	get.Header.Set("Authorization", "Bearer "+adminToken)
	got = httptest.NewRecorder()
	api.ServeHTTP(got, get)
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"username": "`+newUsername+`"`) {
		t.Fatalf("GET renamed admin profile: status = %d, body = %s", got.Code, got.Body.String())
	}

	other := httptest.NewRequest(http.MethodGet, h.config.APIBasePath()+h.config.AdminBasePath()+"/another-admin/profile", nil)
	other.Header.Set("Authorization", "Bearer "+adminToken)
	notFound := httptest.NewRecorder()
	api.ServeHTTP(notFound, other)
	if notFound.Code != http.StatusNotFound {
		t.Fatalf("GET another admin profile: status = %d, body = %s", notFound.Code, notFound.Body.String())
	}

	var payload struct {
		Data apiAdminProfileView `json:"data"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &payload); err != nil || payload.Data.Username != newUsername {
		t.Fatalf("profile payload = %s, error = %v", got.Body.String(), err)
	}
}

func TestAdminAPIChangePasswordRotatesCSRFSecretAndRevokesSessions(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	var auditEvent string
	h.audit = func(event, _ string, details map[string]any, success bool) {
		if success && details["ip"] != nil {
			auditEvent = event
		}
	}
	session := createAdmin(t, svc, setupToken)
	admin, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	apiToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(context.Background(), h.svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, 'profile', ?, ?, ?)`,
		string(security.OwnerAdmin), admin.ID, security.HashToken(apiToken), security.TokenPrefixDisplay(apiToken), string(security.ScopeGlobal)); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := database.EnsureSecret(ctx, svc.serverDB, security.SecretCSRF, security.GenerateSecret); err != nil {
		t.Fatal(err)
	}
	_, beforeVersion, _, err := database.GetSecret(ctx, svc.serverDB, security.SecretCSRF)
	if err != nil {
		t.Fatal(err)
	}
	url := h.config.APIBasePath() + h.config.AdminBasePath() + "/" + admin.Username + "/profile/password"
	request := httptest.NewRequest(http.MethodPost, url, strings.NewReader(`{"current_password":"correct horse battery staple","new_password":"a sufficiently long passphrase"}`))
	request.Header.Set("Authorization", "Bearer "+apiToken)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	jsonAPIForTest(h).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("change password response = %d %s, want empty 204", response.Code, response.Body.String())
	}
	if auditEvent != "admin.password_changed" {
		t.Fatalf("password-change audit event = %q", auditEvent)
	}
	_, afterVersion, _, err := database.GetSecret(ctx, svc.serverDB, security.SecretCSRF)
	if err != nil || afterVersion != beforeVersion+1 {
		t.Fatalf("CSRF secret version = %d (error %v), want %d", afterVersion, err, beforeVersion+1)
	}
	if _, err := svc.CurrentAdmin(ctx, session); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("old admin session remains valid: %v", err)
	}
	if _, _, err := svc.Login(ctx, admin.Username, "a sufficiently long passphrase", "127.0.0.1", "test-agent"); err != nil {
		t.Fatalf("login with new password: %v", err)
	}
}
