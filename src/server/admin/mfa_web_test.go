package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/security"
)

func TestAdminPasskeyPageLocalizesTimesAndKeepsUTCMachineValues(t *testing.T) {
	t.Setenv("TZ", "America/Los_Angeles")
	h, svc, setupToken := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	session := createAdmin(t, svc, setupToken)
	account, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	prefs, err := svc.Preferences(context.Background(), account.ID)
	if err != nil {
		t.Fatal(err)
	}
	prefs.DateFormat, prefs.TimeFormat = "auto", "auto"
	if err := svc.SavePreferences(context.Background(), account.ID, prefs); err != nil {
		t.Fatal(err)
	}
	hashes := testRecoveryCodeHashes()
	encoded, err := json.Marshal(hashes)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(encoded)
	createdAt := time.Date(2026, time.January, 5, 19, 4, 7, 0, time.UTC)
	ackHash := security.HashToken("localized-passkey-ack")
	if err := svc.store.SavePendingAdminPasskey(context.Background(), AdminPasskey{
		AdminID: account.ID, CredentialID: "localized-passkey", PublicKey: "public", Name: "Locale key",
	}, ackHash, hex.EncodeToString(digest[:]), hashes, createdAt); err != nil {
		t.Fatalf("save pending passkey: %v", err)
	}
	if err := svc.store.AcknowledgeAdminPasskey(context.Background(), account.ID, ackHash, createdAt.Add(time.Minute)); err != nil {
		t.Fatalf("activate passkey: %v", err)
	}
	lastUsedAt := createdAt.Add(time.Hour)
	if _, err := svc.store.db.ExecContext(context.Background(), `UPDATE admin_passkeys SET last_used_at = ? WHERE admin_id = ?`, lastUsedAt.Format(time.RFC3339), account.ID); err != nil {
		t.Fatalf("set passkey last-used time: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/"+account.Username+"/profile/security", nil)
	request.Header.Set("Accept-Language", "de")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	h.Web().ServeHTTP(page, request)
	for _, want := range []string{
		`datetime="2026-01-05T19:04:07Z"`, "05.01.2026 11:04:07 PST",
		`datetime="2026-01-05T20:04:07Z"`, "05.01.2026 12:04:07 PST",
	} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), want) {
			t.Fatalf("admin passkey page missing %q: status=%d body=%s", want, page.Code, page.Body.String())
		}
	}
}

func TestAdminRecoveryKeyRotationUsesOneTimePRGView(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	account, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := security.NewCipher(key, 1)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSecurityCipher(cipher)
	setup, err := svc.StartAdminTOTP(context.Background(), account.ID, "correct horse battery staple")
	if err != nil {
		t.Fatalf("start TOTP: %v", err)
	}
	code, err := security.TOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}
	verified, err := svc.ConfirmAdminTOTP(context.Background(), account.ID, code)
	if err != nil {
		t.Fatalf("verify TOTP: %v", err)
	}
	if err := svc.AcknowledgeAdminRecoveryKeys(context.Background(), account.ID, verified.AcknowledgementID); err != nil {
		t.Fatalf("acknowledge initial recovery keys: %v", err)
	}

	path := h.config.AdminBasePath() + "/" + account.Username + "/profile/security/totp/recovery-keys"
	form := url.Values{"current_password": {"correct horse battery staple"}, "totp_code": {code}}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	invalidProof := url.Values{"totp_code": {code}}
	invalidRequest := httptest.NewRequest(http.MethodPost, path, strings.NewReader(invalidProof.Encode()))
	invalidRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	invalidResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusUnauthorized {
		t.Fatalf("recovery-key rotation without current password = %d, want unauthorized", invalidResponse.Code)
	}
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != h.config.AdminBasePath()+"/"+account.Username+"/profile/security" {
		t.Fatalf("recovery-key POST = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var viewCookie *http.Cookie
	for _, candidate := range response.Result().Cookies() {
		if candidate.Name == adminRecoveryViewCookie {
			viewCookie = candidate
		}
	}
	if viewCookie == nil || viewCookie.Value != strconv.FormatInt(account.ID, 10) || strings.Contains(response.Body.String(), viewCookie.Value) {
		t.Fatalf("recovery view cookie must identify the account without disclosing recovery keys: cookie=%v body=%s", viewCookie, response.Body.String())
	}
	headRequest := httptest.NewRequest(http.MethodHead, response.Header().Get("Location"), nil)
	headRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	headRequest.AddCookie(viewCookie)
	headResponse := httptest.NewRecorder()
	if keys := h.takeAdminRecoveryView(headResponse, headRequest, account.ID); len(keys) != security.RecoveryKeyCount {
		t.Fatalf("HEAD recovery keys = %d, want %d for matching GET metadata", len(keys), security.RecoveryKeyCount)
	}
	if len(headResponse.Result().Cookies()) != 0 {
		t.Fatalf("HEAD changed recovery-view cookies: %v", headResponse.Result().Cookies())
	}

	pageRequest := httptest.NewRequest(http.MethodGet, response.Header().Get("Location"), nil)
	pageRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	pageRequest.AddCookie(viewCookie)
	page := httptest.NewRecorder()
	h.Web().ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), "Save your recovery keys") || strings.Count(page.Body.String(), "<li><code") != security.RecoveryKeyCount {
		t.Fatalf("recovery-key view = %d headers=%v body=%s", page.Code, page.Header(), page.Body.String())
	}

	reloadRequest := httptest.NewRequest(http.MethodGet, response.Header().Get("Location"), nil)
	reloadRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	reloadRequest.AddCookie(viewCookie)
	reloaded := httptest.NewRecorder()
	h.Web().ServeHTTP(reloaded, reloadRequest)
	if strings.Contains(reloaded.Body.String(), "Save your recovery keys") {
		t.Fatal("recovery keys remained visible after the one-use view")
	}
}

func TestAdminPasskeyDeleteRequiresCurrentPassword(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	account, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	path := h.config.AdminBasePath() + "/" + account.Username + "/profile/security/passkey/missing-key/delete"
	post := func(password string) *httptest.ResponseRecorder {
		form := url.Values{"current_password": {password}}
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		response := httptest.NewRecorder()
		h.Web().ServeHTTP(response, request)
		return response
	}
	if response := post(""); response.Code != http.StatusUnauthorized {
		t.Fatalf("delete without password status=%d body=%s", response.Code, response.Body.String())
	}
	if response := post("correct horse battery staple"); response.Code != http.StatusNotFound {
		t.Fatalf("delete with password should reach passkey lookup, status=%d body=%s", response.Code, response.Body.String())
	}
}
