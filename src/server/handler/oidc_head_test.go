package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestOIDCStartHEADDoesNotCreateExternalAuthTransaction(t *testing.T) {
	ts, _, _ := newTestServerWithAdmin(t)
	provider := newOIDCLogoutProvider(t)
	defer provider.Close()
	configureOIDCLogout(t, ts, provider.URL)
	ts.handler.publicURLs = urlvars.New(urlvars.Options{Listen: "127.0.0.1", Mode: mode.Development, SkipPublicIPDetection: true})
	failureReason := ""
	ts.handler.securityEvent = func(_ context.Context, _ string, details map[string]any) error {
		failureReason, _ = details["reason"].(string)
		return nil
	}

	headRequest := httptest.NewRequest(http.MethodHead, "http://localhost/server/auth/oidc/corp", nil)
	headRequest.SetPathValue("provider", "corp")
	head := httptest.NewRecorder()
	ts.handler.oidcStart(head, headRequest)
	if head.Code != http.StatusFound || head.Header().Get("Location") == "" {
		t.Fatalf("OIDC start HEAD = %d location=%q reason=%q", head.Code, head.Header().Get("Location"), failureReason)
	}
	assertOIDCTransactionCount(t, ts, 0)

	getRequest := httptest.NewRequest(http.MethodGet, "http://localhost/server/auth/oidc/corp", nil)
	getRequest.SetPathValue("provider", "corp")
	get := httptest.NewRecorder()
	ts.handler.oidcStart(get, getRequest)
	if get.Code != http.StatusFound || get.Header().Get("Location") == "" {
		t.Fatalf("OIDC start GET = %d location=%q", get.Code, get.Header().Get("Location"))
	}
	assertOIDCTransactionCount(t, ts, 1)
}

func TestOIDCCallbackHEADDoesNotConsumeExternalAuthTransaction(t *testing.T) {
	ts, _, _ := newTestServerWithAdmin(t)
	provider := newOIDCLogoutProvider(t)
	defer provider.Close()
	configureOIDCLogout(t, ts, provider.URL)

	const state = "head-callback-state"
	if err := externalauth.SaveTransaction(context.Background(), ts.serverDB, "oidc", "corp", state, "nonce", "verifier", 5*time.Minute); err != nil {
		t.Fatalf("save OIDC transaction: %v", err)
	}

	request := httptest.NewRequest(http.MethodHead, "https://example.test/server/auth/oidc/corp/callback?state="+state+"&code=authorization-code", nil)
	request.SetPathValue("provider", "corp")
	response := httptest.NewRecorder()
	ts.handler.oidcCallback(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("OIDC callback HEAD = %d, Allow=%q; want 405 and Allow: GET", response.Code, response.Header().Get("Allow"))
	}
	assertOIDCTransactionCount(t, ts, 1)
}

func assertOIDCTransactionCount(t *testing.T, ts *testServer, want int) {
	t.Helper()
	var count int
	if err := ts.serverDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM external_auth_transactions WHERE kind = 'oidc' AND provider = 'corp'`).Scan(&count); err != nil {
		t.Fatalf("count OIDC transactions: %v", err)
	}
	if count != want {
		t.Fatalf("OIDC transaction count = %d, want %d", count, want)
	}
}
