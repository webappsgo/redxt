package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestAdminEmailSettingsAPIValidatesAndRedactsSecret(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	admin, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatal(err)
	}
	apiToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(context.Background(), svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, 'profile', ?, ?, ?)`,
		string(security.OwnerAdmin), admin.ID, security.HashToken(apiToken), security.TokenPrefixDisplay(apiToken), string(security.ScopeGlobal)); err != nil {
		t.Fatal(err)
	}
	api := h.API(nil)
	endpoint := h.config.APIBasePath() + h.config.AdminBasePath() + "/email"
	request := httptest.NewRequest(http.MethodGet, endpoint, nil)
	request.Header.Set("Authorization", "Bearer "+apiToken)
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "smtp_password") {
		t.Fatalf("GET email settings = %d %s", response.Code, response.Body.String())
	}

	patch := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPatch, endpoint, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+apiToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		return rec
	}
	response = patch(`{"smtp":{"password":"mail-secret-value","tls":"starttls"},"from":{"name":"Mailer"}}`)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "mail-secret-value") || svc.store.db == nil {
		t.Fatalf("PATCH email settings = %d %s", response.Code, response.Body.String())
	}
	if h.config.Server.Notifications.Email.SMTP.Password != "mail-secret-value" || h.config.Server.Notifications.Email.SMTP.TLS != "starttls" {
		t.Fatal("valid email settings were not applied")
	}
	response = patch(`{"smtp":{"port":65536}}`)
	if response.Code != http.StatusUnprocessableEntity || h.config.Server.Notifications.Email.SMTP.Port == 65536 {
		t.Fatalf("invalid email settings were applied: status=%d body=%s", response.Code, response.Body.String())
	}
	response = patch(`{"smtp":{"password":null}}`)
	if response.Code != http.StatusOK || h.config.Server.Notifications.Email.SMTP.Password != "" || strings.Contains(response.Body.String(), "mail-secret-value") {
		t.Fatalf("clear SMTP password = %d %s", response.Code, response.Body.String())
	}
}
