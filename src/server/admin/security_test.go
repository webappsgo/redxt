package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

func TestDeleteSecurityKeypairRequiresTypedConfirmationAndPassword(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	var deleted bool
	var auditEvent string
	h.securityPGPMetadata = func(context.Context) (string, time.Time, time.Time, bool, error) {
		now := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
		return "fingerprint", now, now.AddDate(2, 0, 0), true, nil
	}
	h.securityPGPPublic = func(context.Context) (string, error) { return "public-key", nil }
	h.deleteSecurityPGP = func(context.Context) error { deleted = true; return nil }
	h.audit = func(event, _ string, _ map[string]any, success bool) {
		if success {
			auditEvent = event
		}
	}
	base := h.config.AdminBasePath()
	mux := h.Web()

	h.config.Server.I18n.Enabled = true
	page := httptest.NewRequest(http.MethodGet, base+"/security/keypair", nil)
	page.Host = "redxt-example.onion"
	page.Header.Set("Accept-Language", "de")
	page.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	pageResponse := httptest.NewRecorder()
	mux.ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Das Löschen beider Schlüssel") || !strings.Contains(pageResponse.Body.String(), `name="confirm"`) || !strings.Contains(pageResponse.Body.String(), `name="reason"`) || !strings.Contains(pageResponse.Body.String(), "DELETE PGP KEY") || !strings.Contains(pageResponse.Body.String(), "/security/keypair/publish") || !strings.Contains(pageResponse.Body.String(), "/security/keypair/export") || !strings.Contains(pageResponse.Body.String(), "/security/keypair/import") || !strings.Contains(pageResponse.Body.String(), `<time datetime="2026-01-02T03:04:05Z">02.01.2026 03:04:05 UTC</time>`) {
		t.Fatalf("GET keypair page: status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}

	post := func(confirmation, password string) *httptest.ResponseRecorder {
		form := url.Values{"confirm": {confirmation}, "password": {password}, "reason": {"Key removal after scheduled migration"}}
		req := httptest.NewRequest(http.MethodPost, base+"/security/keypair/delete", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if got := post("delete", "correct horse battery staple"); got.Code != http.StatusBadRequest || deleted {
		t.Fatalf("wrong typed confirmation: status=%d deleted=%t", got.Code, deleted)
	}
	if got := post("DELETE PGP KEY", "wrong password"); got.Code != http.StatusUnauthorized || deleted {
		t.Fatalf("wrong password: status=%d deleted=%t", got.Code, deleted)
	}
	if got := post("DELETE PGP KEY", "correct horse battery staple"); got.Code != http.StatusSeeOther || !deleted || auditEvent != "security.keypair_deleted" {
		t.Fatalf("confirmed deletion: status=%d deleted=%t audit=%q", got.Code, deleted, auditEvent)
	}
}

func TestRotateSecurityKeypairRequiresSensitiveConfirmation(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	var rotated, auditSuccess bool
	var auditEvent, auditReason string
	h.rotateSecurityPGP = func(context.Context, string) error {
		rotated = true
		return nil
	}
	h.audit = func(event, _ string, details map[string]any, success bool) {
		auditEvent = event
		auditSuccess = success
		auditReason, _ = details["reason"].(string)
	}
	base := h.config.AdminBasePath()
	post := func(confirmation, password string) *httptest.ResponseRecorder {
		form := url.Values{"confirm": {confirmation}, "password": {password}, "reason": {"Rotating key after scheduled migration"}}
		req := httptest.NewRequest(http.MethodPost, base+"/security/keypair/rotate", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
		rec := httptest.NewRecorder()
		h.Web().ServeHTTP(rec, req)
		return rec
	}
	if got := post("rotate", "correct horse battery staple"); got.Code != http.StatusBadRequest || rotated {
		t.Fatalf("wrong typed confirmation: status=%d rotated=%t", got.Code, rotated)
	}
	if got := post("ROTATE PGP KEY", "wrong password"); got.Code != http.StatusUnauthorized || rotated {
		t.Fatalf("wrong password: status=%d rotated=%t", got.Code, rotated)
	}
	if got := post("ROTATE PGP KEY", "correct horse battery staple"); got.Code != http.StatusSeeOther || !rotated || auditEvent != "security.keypair_rotated" || !auditSuccess || auditReason != "Rotating key after scheduled migration" {
		t.Fatalf("confirmed rotation: status=%d rotated=%t audit=%q success=%t reason=%q", got.Code, rotated, auditEvent, auditSuccess, auditReason)
	}
}

func TestRotateInstallationSecretRequiresROTATEPasswordAndReason(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	var called bool
	h.rotateInstallationSecret = func(_ context.Context, actor, ip, reason string) error {
		called = actor != "" && ip != "" && reason == "Rotate after incident response"
		return nil
	}
	base := h.config.AdminBasePath()
	post := func(confirmation, password, reason string) *httptest.ResponseRecorder {
		form := url.Values{"confirm": {confirmation}, "password": {password}, "reason": {reason}}
		req := httptest.NewRequest(http.MethodPost, base+"/security/keypair/installation-secret/rotate", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
		rec := httptest.NewRecorder()
		h.Web().ServeHTTP(rec, req)
		return rec
	}
	if got := post("ROTATE SECRET", "correct horse battery staple", "Rotate after incident response"); got.Code != http.StatusBadRequest || called {
		t.Fatalf("wrong confirmation: status=%d called=%t", got.Code, called)
	}
	if got := post("ROTATE", "wrong password", "Rotate after incident response"); got.Code != http.StatusUnauthorized || called {
		t.Fatalf("wrong password: status=%d called=%t", got.Code, called)
	}
	if got := post("ROTATE", "correct horse battery staple", "short"); got.Code != http.StatusBadRequest || called {
		t.Fatalf("short reason: status=%d called=%t", got.Code, called)
	}
	if got := post("ROTATE", "correct horse battery staple", "Rotate after incident response"); got.Code != http.StatusSeeOther || !called {
		t.Fatalf("valid rotation: status=%d called=%t", got.Code, called)
	}
}

func TestRotationFailureResponseNamesUnavailableConditions(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		messageKey string
		status     int
	}{
		{name: "degraded node", err: database.ErrClusterDegraded, messageKey: "admin_security.rotation_cluster_degraded", status: http.StatusServiceUnavailable},
		{name: "database health unavailable", err: database.ErrSecretRotationDatabaseUnavailable, messageKey: "admin_security.rotation_health_unavailable", status: http.StatusServiceUnavailable},
		{name: "previous key grace period", err: database.ErrPreviousEncryptionKeyExists, messageKey: "admin_security.rotation_previous_exists", status: http.StatusConflict},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			messageKey, status := rotationFailureResponse(test.err)
			if messageKey != test.messageKey || status != test.status {
				t.Fatalf("rotationFailureResponse() = (%q, %d), want (%q, %d)", messageKey, status, test.messageKey, test.status)
			}
		})
	}
}

func TestInstallationSecretRotationIsAvailableWithoutPGPKeypair(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	h.securityPGPMetadata = func(context.Context) (string, time.Time, time.Time, bool, error) {
		return "", time.Time{}, time.Time{}, false, nil
	}
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/keypair", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "/security/keypair/installation-secret/rotate") || !strings.Contains(response.Body.String(), `name="confirm"`) {
		t.Fatalf("GET keypair page without PGP keys: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestSensitiveActionRateLimitPersistsInServerDatabase(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	admin, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 5; attempt++ {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/security/keypair/delete", nil)
		if !h.allowSecurityAction(response, request, admin, "keypair_delete") {
			t.Fatalf("sensitive action attempt %d was rejected", attempt)
		}
	}
	rejected := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/security/keypair/delete", nil)
	if h.allowSecurityAction(rejected, request, admin, "keypair_delete") || rejected.Code != http.StatusTooManyRequests {
		t.Fatalf("sixth sensitive action: allowed response=%d", rejected.Code)
	}
	secondHandler, err := New(Options{Service: svc, Config: h.config})
	if err != nil {
		t.Fatal(err)
	}
	restarted := httptest.NewRecorder()
	if secondHandler.allowSecurityAction(restarted, request, admin, "keypair_delete") || restarted.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limit was not retained by a new handler: response=%d", restarted.Code)
	}
}

func TestPrivateKeyExportRateLimitIsOnePerHour(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	admin, err := svc.CurrentAdmin(context.Background(), sessionToken)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/security/keypair/export", nil)
	if !h.allowSecurityAction(httptest.NewRecorder(), request, admin, "private_key_export") {
		t.Fatal("first private-key export attempt was rejected")
	}
	rejected := httptest.NewRecorder()
	if h.allowSecurityAction(rejected, request, admin, "private_key_export") || rejected.Code != http.StatusTooManyRequests {
		t.Fatalf("second private-key export attempt: response=%d", rejected.Code)
	}
}

func TestSecurityReportStatusMovesOnlyForward(t *testing.T) {
	tests := []struct {
		old, next string
		want      bool
	}{
		{"received", "received", true},
		{"received", "triaged", true},
		{"received", "wont_fix", true},
		{"triaged", "confirmed", true},
		{"confirmed", "patching", true},
		{"patching", "disclosed", true},
		{"triaged", "received", false},
		{"disclosed", "patching", false},
		{"wont_fix", "triaged", false},
	}
	for _, tc := range tests {
		t.Run(tc.old+"_to_"+tc.next, func(t *testing.T) {
			if got := reportTransitionAllowed(tc.old, tc.next); got != tc.want {
				t.Fatalf("reportTransitionAllowed(%q, %q) = %t, want %t", tc.old, tc.next, got, tc.want)
			}
		})
	}
}

func TestAdminSecurityNotificationKeyIsStoredInAdminProfile(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	created, err := store.CreateAdmin(ctx, Admin{Username: "security-admin", Email: "security@example.test", PasswordHash: "hash"})
	if err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	const publicKey = "-----BEGIN PGP PUBLIC KEY BLOCK-----\npublic-key\n-----END PGP PUBLIC KEY BLOCK-----"
	if err := store.UpdatePGPPublicKey(ctx, created.ID, publicKey); err != nil {
		t.Fatalf("UpdatePGPPublicKey: %v", err)
	}
	loaded, err := store.AdminByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("AdminByID: %v", err)
	}
	if loaded.PGPPublicKey != publicKey {
		t.Fatalf("PGPPublicKey = %q, want stored profile key", loaded.PGPPublicKey)
	}
}
