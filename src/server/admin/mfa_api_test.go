package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestAdminPasskeyAPIListsRenamesAndRevokesOwnCredential(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	account, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(context.Background(), svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, 'mfa-test', ?, ?, ?)`,
		string(security.OwnerAdmin), account.ID, security.HashToken(bearer), security.TokenPrefixDisplay(bearer), string(security.ScopeGlobal)); err != nil {
		t.Fatal(err)
	}
	hashes := testRecoveryCodeHashes()
	encoded, err := json.Marshal(hashes)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(encoded)
	if err := svc.store.SavePendingAdminPasskey(context.Background(), AdminPasskey{AdminID: account.ID,
		CredentialID: "api-passkey-credential", PublicKey: "public", Name: "Original"},
		security.HashToken("api-passkey-ack"), hex.EncodeToString(digest[:]), hashes, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.AcknowledgeAdminPasskey(context.Background(), account.ID, security.HashToken("api-passkey-ack"), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	keys, err := svc.store.AdminPasskeys(context.Background(), account.ID)
	if err != nil || len(keys) != 1 {
		t.Fatalf("admin passkeys = %+v, error = %v", keys, err)
	}
	webRequest := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/"+account.Username+"/profile/security", nil)
	webRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	webPage := httptest.NewRecorder()
	h.Web().ServeHTTP(webPage, webRequest)
	for _, want := range []string{keys[0].PublicID, "/rename", "/revoke", `name="csrf_token"`} {
		if webPage.Code != http.StatusOK || !strings.Contains(webPage.Body.String(), want) {
			t.Fatalf("admin passkey page missing %q: %d %s", want, webPage.Code, webPage.Body.String())
		}
	}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + "/server/" + strings.TrimPrefix(h.config.AdminBasePath(), "/server/") + "/" + account.Username + "/profile/security"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		api.ServeHTTP(res, req)
		return res
	}
	listed := call(http.MethodGet, base, "")
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), "api-passkey-credential") || strings.Contains(listed.Body.String(), "public") || !strings.Contains(listed.Body.String(), keys[0].PublicID) {
		t.Fatalf("safe passkey list response: %d %s", listed.Code, listed.Body.String())
	}
	path := base + "/passkey/" + keys[0].PublicID
	renamed := call(http.MethodPatch, path, `{"name":"Travel key"}`)
	if renamed.Code != http.StatusOK || !strings.Contains(renamed.Body.String(), `"name": "Travel key"`) || !strings.Contains(renamed.Body.String(), keys[0].PublicID) {
		t.Fatalf("rename passkey: %d %s", renamed.Code, renamed.Body.String())
	}
	invalid := call(http.MethodPatch, path, `{"name":"bad\nname"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid rename status = %d, body=%s", invalid.Code, invalid.Body.String())
	}
	revoked := call(http.MethodDelete, path, "")
	if revoked.Code != http.StatusNoContent {
		t.Fatalf("revoke passkey: %d %s", revoked.Code, revoked.Body.String())
	}
	if again := call(http.MethodDelete, path, ""); again.Code != http.StatusNotFound {
		t.Fatalf("repeat revoke status = %d, body=%s", again.Code, again.Body.String())
	}
}
