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

	"github.com/webappsgo/redxt/src/security"
)

func TestAgentSigningKeyActionsAreAvailableOnAdminAgentsPage(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	account, err := svc.store.PrimaryAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	recoveryHashes := testRecoveryCodeHashes()
	encodedHashes, err := json.Marshal(recoveryHashes)
	if err != nil {
		t.Fatal(err)
	}
	recoveryDigest := sha256.Sum256(encodedHashes)
	if err := svc.store.SavePendingAdminPasskey(context.Background(), AdminPasskey{
		AdminID: account.ID, CredentialID: "signing-key-page-passkey", PublicKey: "public", Name: "Test passkey",
	}, security.HashToken("signing-key-passkey-ack"), hex.EncodeToString(recoveryDigest[:]), recoveryHashes, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.AcknowledgeAdminPasskey(context.Background(), account.ID, security.HashToken("signing-key-passkey-ack"), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	key, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Agents.SigningKey = key
	h.rotateAgentSigningKey = func(context.Context, string) (string, string, int, error) {
		return "0123456789abcdef", "fedcba9876543210", 0, nil
	}
	h.revokeAgentSigningKey = func(context.Context, string, string) (int, error) {
		return 0, nil
	}
	request := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/agents", nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	for _, want := range []string{
		`action="` + h.config.AdminBasePath() + `/agents/signing-key/rotate"`,
		`action="` + h.config.AdminBasePath() + `/agents/signing-key/revoke"`,
		`name="current_password"`, `name="csrf_token"`, `name="kid"`,
		`data-admin-passkey-reauth="true"`,
	} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), want) {
			t.Fatalf("agent page missing %q: %d %s", want, response.Code, response.Body.String())
		}
	}
}
