package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/security"
)

func TestOIDCAPIExchangeEncryptsAndConsumesSessionResult(t *testing.T) {
	ts, adminService, _ := newTestServerWithAdmin(t)
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	ts.handler.config.Server.Security.EncryptionKey = key
	ts.handler.config.Server.Security.EncryptionKeyVersion = 1
	ts.handler.config.Server.Auth.OIDC.Enabled = true
	ts.handler.config.Server.Auth.OIDC.Providers = []map[string]any{{
		"name": "corp", "enabled": true,
		"issuer": "https://idp.example.test", "client_id": "redxt-test", "client_secret": "test-secret",
	}}

	const requestID = "native-request-id"
	if err := externalauth.SaveAPITransaction(context.Background(), adminService.ServerDB(), "corp", "state", "nonce", "verifier", requestID, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	stateHash := security.HashToken("state")
	callback := httptest.NewRequest(http.MethodGet, "/server/auth/oidc/corp/callback", nil)
	callback.SetPathValue("provider", "corp")
	callbackResponse := httptest.NewRecorder()
	if !ts.handler.completeOIDCAPI(callbackResponse, callback, stateHash, map[string]any{"token": "session-secret"}) {
		t.Fatal("OIDC API callback did not complete the native transaction")
	}
	if callbackResponse.Code != http.StatusOK || !strings.Contains(callbackResponse.Body.String(), "One-time code:") {
		t.Fatalf("callback response status = %d or one-time code was absent", callbackResponse.Code)
	}

	var stored string
	if err := adminService.ServerDB().QueryRow(`SELECT api_result FROM external_auth_transactions WHERE state_hash = ?`, stateHash).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "session-secret") {
		t.Fatal("native session credential was stored in plaintext")
	}

	codeStart := strings.Index(callbackResponse.Body.String(), "<code>")
	if codeStart < 0 {
		t.Fatal("callback response did not include its one-time code")
	}
	codeStart += len("<code>")
	codeEnd := strings.Index(callbackResponse.Body.String()[codeStart:], "</code>")
	if codeEnd < 1 {
		t.Fatal("callback response one-time code was empty")
	}
	code := callbackResponse.Body.String()[codeStart : codeStart+codeEnd]
	body, err := json.Marshal(map[string]string{"request_id": requestID, "code": code})
	if err != nil {
		t.Fatal(err)
	}
	exchange := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/oidc/corp/callback", strings.NewReader(string(body)))
	exchange.Header.Set("Content-Type", "application/json")
	exchange.SetPathValue("provider", "corp")
	exchangeResponse := httptest.NewRecorder()
	ts.handler.apiOIDCCallbackExchange(exchangeResponse, exchange)
	if exchangeResponse.Code != http.StatusOK || !strings.Contains(exchangeResponse.Body.String(), "session-secret") {
		t.Fatalf("exchange response status = %d or session result was absent", exchangeResponse.Code)
	}

	replayRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/oidc/corp/callback", strings.NewReader(string(body)))
	replayRequest.Header.Set("Content-Type", "application/json")
	replayRequest.SetPathValue("provider", "corp")
	replay := httptest.NewRecorder()
	ts.handler.apiOIDCCallbackExchange(replay, replayRequest)
	if replay.Code != http.StatusBadRequest {
		t.Fatalf("replayed exchange status = %d, want %d", replay.Code, http.StatusBadRequest)
	}
}
