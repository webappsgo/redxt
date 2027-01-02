package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/service"
)

func newOIDCLogoutProvider(t *testing.T) *httptest.Server {
	t.Helper()
	var issuer string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"end_session_endpoint":                  issuer + "/logout",
		})
	}))
	issuer = server.URL
	return server
}

func prepareOIDCLogoutSession(t *testing.T, ts *testServer) string {
	t.Helper()
	account, _, err := ts.svc.SyncExternalUser(t.Context(), service.ExternalUserInput{
		Source: "oidc:corp", ExternalID: "subject-logout", Username: "oidc-logout-user",
		Role: "user", AutoRegister: true,
	})
	if err != nil {
		t.Fatal("create OIDC test user")
	}
	result, err := ts.svc.CompleteExternalLogin(t.Context(), account.ID, "127.0.0.1", "test", "oidc:corp", "sid-logout", "subject-logout")
	if err != nil {
		t.Fatal("create OIDC test session")
	}
	return result.SessionToken
}

func configureOIDCLogout(t *testing.T, ts *testServer, issuer string) {
	t.Helper()
	ts.handler.config.Server.Auth.OIDC.Enabled = true
	ts.handler.config.Server.Auth.OIDC.Providers = []map[string]any{{
		"name": "corp", "enabled": true, "issuer": issuer,
		"client_id": "redxt-client", "client_secret": "provider-secret",
	}}
}

func TestOIDCWebLogoutEndsLocalSessionAndRedirectsToProvider(t *testing.T) {
	ts := newTestServer(t)
	provider := newOIDCLogoutProvider(t)
	defer provider.Close()
	configureOIDCLogout(t, ts, provider.URL)
	token := prepareOIDCLogoutSession(t, ts)
	response := ts.do(t, http.MethodPost, "/server/auth/logout", nil, &http.Cookie{
		Name: ts.handler.SessionCookieName(), Value: token,
	})
	if response.Code != http.StatusSeeOther {
		t.Fatalf("web logout status = %d, want %d", response.Code, http.StatusSeeOther)
	}
	logoutURL, err := url.Parse(response.Header().Get("Location"))
	if err != nil || logoutURL.Path != "/logout" || logoutURL.Query().Get("client_id") != "redxt-client" || logoutURL.Query().Get("post_logout_redirect_uri") != "https://example.test/server/auth/login" {
		t.Fatalf("web logout destination = %q, error=%v", response.Header().Get("Location"), err)
	}
	if logoutURL.Query().Has("id_token_hint") {
		t.Fatal("web logout included an ID-token hint")
	}
	if _, err := ts.svc.Store().SessionByHash(context.Background(), security.HashToken(token)); err == nil {
		t.Fatal("web logout left the local OIDC session active")
	}
}

func TestOIDCAPILogoutReturnsProviderURLAfterLocalLogout(t *testing.T) {
	ts := newTestServer(t)
	provider := newOIDCLogoutProvider(t)
	defer provider.Close()
	configureOIDCLogout(t, ts, provider.URL)
	token := prepareOIDCLogoutSession(t, ts)
	response := ts.do(t, http.MethodPost, ts.base+"/server/auth/logout", nil, &http.Cookie{
		Name: ts.handler.SessionCookieName(), Value: token,
	})
	if response.Code != http.StatusOK {
		t.Fatalf("API logout status = %d, want %d", response.Code, http.StatusOK)
	}
	var payload struct {
		OK   bool `json:"ok"`
		Data struct {
			SignedOut bool   `json:"signed_out"`
			LogoutURL string `json:"logout_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	logoutURL, err := url.Parse(payload.Data.LogoutURL)
	if !payload.OK || !payload.Data.SignedOut || err != nil || logoutURL.Query().Get("client_id") != "redxt-client" {
		t.Fatal("API logout did not return the provider logout URL")
	}
	if _, err := ts.svc.Store().SessionByHash(context.Background(), security.HashToken(token)); err == nil {
		t.Fatal("API logout left the local OIDC session active")
	}
}

func TestOIDCLogoutDisabledEndsOnlyLocalSession(t *testing.T) {
	ts := newTestServer(t)
	provider := newOIDCLogoutProvider(t)
	defer provider.Close()
	configureOIDCLogout(t, ts, provider.URL)
	ts.handler.config.Server.Auth.OIDC.Providers[0]["rp_initiated_logout"] = false
	var audit map[string]any
	ts.handler.securityEvent = func(_ context.Context, event string, fields map[string]any) error {
		if event == "oidc.logout" {
			audit = fields
		}
		return nil
	}
	token := prepareOIDCLogoutSession(t, ts)
	response := ts.do(t, http.MethodPost, "/server/auth/logout", nil, &http.Cookie{
		Name: ts.handler.SessionCookieName(), Value: token,
	})
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login" {
		t.Fatalf("disabled RP logout = %d, %q; want local sign-in page", response.Code, response.Header().Get("Location"))
	}
	if audit["provider"] != "corp" || audit["idp_rp_initiated_logout"] != false {
		t.Fatalf("OIDC logout audit = %#v", audit)
	}
	if _, err := ts.svc.Store().SessionByHash(context.Background(), security.HashToken(token)); err == nil {
		t.Fatal("local logout left the OIDC session active")
	}
}
