package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestAgentSigningKeyActionAPIRequiresAccountProofAndQueuesActions(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	createAdmin(t, svc, setupToken)
	account, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(context.Background(), svc.store.db, database.TimeoutWrite,
		`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, scope) VALUES (?, ?, 'signing-key-test', ?, ?, ?)`,
		string(security.OwnerAdmin), account.ID, security.HashToken(bearer), security.TokenPrefixDisplay(bearer), string(security.ScopeGlobal)); err != nil {
		t.Fatal(err)
	}
	currentKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Agents.SigningKey = currentKey
	_, currentKID, err := security.AgentSigningPublicKey(currentKey)
	if err != nil {
		t.Fatal(err)
	}
	rotations, revocations := 0, 0
	h.rotateAgentSigningKey = func(context.Context, string) (string, string, int, error) {
		rotations++
		return "0123456789abcdef", currentKID, 3, nil
	}
	h.revokeAgentSigningKey = func(_ context.Context, _ string, kid string) (int, error) {
		revocations++
		if kid != "abcdef0123456789" {
			t.Fatalf("revocation kid = %q", kid)
		}
		return 3, nil
	}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/agents/signing-key"
	call := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		api.ServeHTTP(res, req)
		return res
	}
	if response := call("/rotate", `{}`); response.Code != http.StatusUnauthorized {
		t.Fatalf("rotation without password: %d %s", response.Code, response.Body.String())
	}
	rotated := call("/rotate", `{"current_password":"correct horse battery staple"}`)
	if rotated.Code != http.StatusOK || !strings.Contains(rotated.Body.String(), `"previous_kid": "`+currentKID+`"`) || !strings.Contains(rotated.Body.String(), `"agents": 3`) {
		t.Fatalf("rotation response: %d %s", rotated.Code, rotated.Body.String())
	}
	revoked := call("/revoke", `{"kid":"abcdef0123456789","current_password":"correct horse battery staple"}`)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"kid": "abcdef0123456789"`) || !strings.Contains(revoked.Body.String(), `"agents": 3`) {
		t.Fatalf("revocation response: %d %s", revoked.Code, revoked.Body.String())
	}
	if response := call("/revoke", `{"kid":"`+currentKID+`","current_password":"correct horse battery staple"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("current-key revocation status = %d, body=%s", response.Code, response.Body.String())
	}
	if rotations != 1 || revocations != 1 {
		t.Fatalf("action callbacks = rotations:%d revocations:%d", rotations, revocations)
	}
	var envelope map[string]any
	if err := json.Unmarshal(rotated.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
}
