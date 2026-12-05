package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDeleteSecurityKeypairRequiresTypedConfirmationAndPassword(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	sessionToken := createAdmin(t, svc, setupToken)
	var deleted bool
	var auditEvent string
	h.securityPGPMetadata = func(context.Context) (string, time.Time, time.Time, bool, error) {
		now := time.Now().UTC()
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

	page := httptest.NewRequest(http.MethodGet, base+"/security/keypair", nil)
	page.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	pageResponse := httptest.NewRecorder()
	mux.ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "stored and in-flight PGP-encrypted reports undecryptable") || !strings.Contains(pageResponse.Body.String(), `name="confirmation"`) || !strings.Contains(pageResponse.Body.String(), "DELETE PGP KEY") {
		t.Fatalf("GET keypair page: status=%d body=%s", pageResponse.Code, pageResponse.Body.String())
	}

	post := func(confirmation, password string) *httptest.ResponseRecorder {
		form := url.Values{"confirmation": {confirmation}, "password": {password}}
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
