package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminSecurityPGPProfileUsesRequestLanguage(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	session := createAdmin(t, svc, setupToken)
	account, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatalf("resolve admin session: %v", err)
	}
	path := h.config.AdminBasePath() + "/" + account.Username + "/profile/security/pgp"
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Accept-Language", "de")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Sicherheitsschlüssel für Benachrichtigungen") || !strings.Contains(body, "ASCII-armierter öffentlicher Schlüssel") || !strings.Contains(body, "Öffentlichen Schlüssel speichern") || strings.Contains(body, "Register your OpenPGP public key") {
		t.Fatalf("German security-key page = %d: %s", response.Code, body)
	}
}

func TestAdminProfileUsesRequestLanguage(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	session := createAdmin(t, svc, setupToken)
	account, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatalf("resolve admin session: %v", err)
	}
	path := h.config.AdminBasePath() + "/" + account.Username + "/profile"
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Accept-Language", "de")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Kontosicherheit") || !strings.Contains(body, "Profil-API-Token") || !strings.Contains(body, "Profil-Token ausstellen oder erneuern") || strings.Contains(body, ">Profile API token<") {
		t.Fatalf("German admin profile page = %d: %s", response.Code, body)
	}
}

func TestAdminMFAProfileUsesRequestLanguage(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	session := createAdmin(t, svc, setupToken)
	account, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatalf("resolve admin session: %v", err)
	}
	path := h.config.AdminBasePath() + "/" + account.Username + "/profile/security"
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Accept-Language", "de")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Kontosicherheit") || !strings.Contains(body, "Zwei-Faktor-Authentifizierung") || strings.Contains(body, "Add an extra layer of security") {
		t.Fatalf("German admin MFA page = %d: %s", response.Code, body)
	}
}
