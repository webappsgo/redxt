package externalauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestNewOIDCClientReadsDiscoveredEndSessionEndpoint(t *testing.T) {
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
	defer server.Close()
	issuer = server.URL

	client, err := NewOIDCClient(t.Context(), map[string]any{
		"issuer": issuer, "client_id": "redxt-client", "client_secret": "provider-secret",
	}, "")
	if err != nil {
		t.Fatal("NewOIDCClient failed to load provider discovery")
	}
	got, ok := client.EndSessionURL("https://redxt.example.test/server/auth/login")
	if !ok {
		t.Fatal("discovered end-session endpoint was not available")
	}
	parsed, err := url.Parse(got)
	if err != nil || parsed.Path != "/logout" {
		t.Fatalf("discovered logout URL = %q, error=%v", got, err)
	}
}

func TestOIDCEndSessionURLIncludesClientAndValidatedReturnURI(t *testing.T) {
	client := &OIDCClient{clientID: "redxt-client", endSessionEndpoint: "https://id.example.test/logout?tenant=corp"}
	got, ok := client.EndSessionURL("https://redxt.example.test/server/auth/login")
	if !ok {
		t.Fatal("valid end-session metadata did not produce a logout URL")
	}
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	if parsed.Host != "id.example.test" || query.Get("tenant") != "corp" || query.Get("client_id") != "redxt-client" || query.Get("post_logout_redirect_uri") != "https://redxt.example.test/server/auth/login" {
		t.Fatalf("unexpected end-session URL parameters: %s", got)
	}
	if query.Has("id_token_hint") {
		t.Fatal("logout URL must not contain an ID-token hint")
	}
}

func TestOIDCEndSessionURLRejectsInvalidOrUntrustedURLs(t *testing.T) {
	client := &OIDCClient{clientID: "redxt-client", endSessionEndpoint: "https://id.example.test/logout"}
	for _, test := range []struct {
		name     string
		endpoint string
		redirect string
	}{
		{name: "missing endpoint", endpoint: "", redirect: "https://redxt.example.test/server/auth/login"},
		{name: "http endpoint", endpoint: "http://id.example.test/logout", redirect: "https://redxt.example.test/server/auth/login"},
		{name: "relative return URI", endpoint: "https://id.example.test/logout", redirect: "/server/auth/login"},
		{name: "credentialed return URI", endpoint: "https://id.example.test/logout", redirect: "https://user:redxt@example.test/logout"}, // trufflehog:ignore
		{name: "fragment return URI", endpoint: "https://id.example.test/logout", redirect: "https://redxt.example.test/logout#fragment"},
	} {
		t.Run(test.name, func(t *testing.T) {
			client.endSessionEndpoint = test.endpoint
			if got, ok := client.EndSessionURL(test.redirect); ok || got != "" {
				t.Fatalf("EndSessionURL(%q) = %q, %t; want empty, false", test.redirect, got, ok)
			}
		})
	}
}
