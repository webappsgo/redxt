package externalauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCIdentity contains only claims needed by account mapping and session lifecycle.
type OIDCIdentity struct {
	Subject   string
	SessionID string
	Username  string
	Email     string
	Name      string
	Groups    []string
}

// OIDCClient performs the Authorization Code flow with PKCE and verified ID tokens.
type OIDCClient struct {
	config             oauth2.Config
	verifier           *oidc.IDTokenVerifier
	clientID           string
	issuer             string
	endSessionEndpoint string
	claimMap           map[string]string
	clockSkew          time.Duration
}

var oidcDiscoveryCache = struct {
	sync.Mutex
	providers map[string]cachedOIDCProvider
}{providers: make(map[string]cachedOIDCProvider)}

type cachedOIDCProvider struct {
	provider *oidc.Provider
	expires  time.Time
}

func oidcProvider(issuer string) cachedOIDCProvider {
	oidcDiscoveryCache.Lock()
	defer oidcDiscoveryCache.Unlock()
	return oidcDiscoveryCache.providers[issuer]
}

func storeOIDCProvider(issuer string, provider *oidc.Provider, ttl time.Duration) cachedOIDCProvider {
	entry := cachedOIDCProvider{provider: provider, expires: time.Now().Add(ttl)}
	oidcDiscoveryCache.Lock()
	oidcDiscoveryCache.providers[issuer] = entry
	oidcDiscoveryCache.Unlock()
	return entry
}

// NewOIDCClient discovers an issuer and prepares strict ID-token verification.
func NewOIDCClient(ctx context.Context, provider map[string]any, redirectURL string) (*OIDCClient, error) {
	issuer := stringValue(provider["issuer"])
	clientID := stringValue(provider["client_id"])
	secret := stringValue(provider["client_secret"])
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || clientID == "" || secret == "" {
		return nil, errors.New("invalid OIDC provider configuration")
	}
	if parsed.Scheme != "https" && !isLoopbackHost(parsed.Hostname()) {
		return nil, errors.New("OIDC issuer must use HTTPS")
	}
	clockSkew := durationValue(provider["clock_skew"], 2*time.Minute)
	if clockSkew < 0 || clockSkew > 10*time.Minute {
		return nil, errors.New("invalid OIDC clock skew")
	}
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("OIDC HTTP transport is unavailable")
	}
	transport = transport.Clone()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	ctx = oidc.ClientContext(ctx, client)
	ttl := durationValue(provider["discovery_cache_ttl"], time.Hour)
	if ttl <= 0 || ttl > 24*time.Hour {
		return nil, errors.New("invalid OIDC discovery cache lifetime")
	}
	providerEntry := oidcProvider(issuer)
	if providerEntry.provider == nil || !time.Now().Before(providerEntry.expires) {
		discoveryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		discovered, discoverErr := oidc.NewProvider(discoveryCtx, issuer)
		cancel()
		if discoverErr != nil {
			return nil, fmt.Errorf("OIDC discovery failed: %w", discoverErr)
		}
		providerEntry = storeOIDCProvider(issuer, discovered, ttl)
	}
	discovered := providerEntry.provider
	var discoveryClaims struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	_ = discovered.Claims(&discoveryClaims)
	var scopes []string
	if raw, ok := provider["scopes"].([]any); ok {
		for _, scope := range raw {
			if value, ok := scope.(string); ok && strings.TrimSpace(value) != "" {
				scopes = append(scopes, value)
			}
		}
	}
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	} else if !hasValue(scopes, oidc.ScopeOpenID) {
		scopes = append(scopes, oidc.ScopeOpenID)
	}
	claims := map[string]string{"username": "preferred_username", "email": "email", "name": "name", "groups": "groups"}
	if configured, ok := provider["claims_mapping"].(map[string]any); ok {
		for key, value := range configured {
			claim, valid := value.(string)
			if valid && claim != "" && (key == "username" || key == "email" || key == "name" || key == "groups") {
				claims[key] = claim
			}
		}
	}
	return &OIDCClient{
		config:   oauth2.Config{ClientID: clientID, ClientSecret: secret, Endpoint: discovered.Endpoint(), RedirectURL: redirectURL, Scopes: scopes},
		verifier: discovered.Verifier(&oidc.Config{ClientID: clientID, SkipIssuerCheck: false, SkipExpiryCheck: true}),
		clientID: clientID, issuer: issuer, endSessionEndpoint: strings.TrimSpace(discoveryClaims.EndSessionEndpoint), claimMap: claims, clockSkew: clockSkew,
	}, nil
}

// EndSessionURL builds an RP-initiated logout URL only when discovery advertises
// a valid endpoint and the caller supplies an absolute post-logout URI.
func (c *OIDCClient) EndSessionURL(postLogoutRedirectURI string) (string, bool) {
	if c == nil || c.clientID == "" || c.endSessionEndpoint == "" {
		return "", false
	}
	endpoint, err := url.Parse(c.endSessionEndpoint)
	if err != nil || !validOIDCWebURL(endpoint) {
		return "", false
	}
	redirectURI, err := url.Parse(postLogoutRedirectURI)
	if err != nil || !validOIDCWebURL(redirectURI) {
		return "", false
	}
	query := endpoint.Query()
	query.Set("client_id", c.clientID)
	query.Set("post_logout_redirect_uri", redirectURI.String())
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), true
}

func validOIDCWebURL(parsed *url.URL) bool {
	if parsed == nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	return parsed.Scheme == "https" || (parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()))
}

// AuthorizationURL creates an Authorization Code URL with a mandatory S256 PKCE challenge.
func (c *OIDCClient) AuthorizationURL(state, nonce, verifier string) string {
	challenge := oauth2.S256ChallengeFromVerifier(verifier)
	return c.config.AuthCodeURL(state,
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
}

// Exchange validates the ID-token signature, issuer, audience, nonce and time claims.
func (c *OIDCClient) Exchange(ctx context.Context, code, verifier, expectedNonce string) (OIDCIdentity, error) {
	if code == "" || verifier == "" || expectedNonce == "" {
		return OIDCIdentity{}, errors.New("invalid OIDC callback")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	token, err := c.config.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", verifier))
	if err != nil {
		return OIDCIdentity{}, errors.New("OIDC code exchange failed")
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok || raw == "" {
		return OIDCIdentity{}, errors.New("OIDC response lacks an ID token")
	}
	idToken, err := c.verifier.Verify(ctx, raw)
	if err != nil || idToken.Nonce == "" || idToken.Nonce != expectedNonce || !c.validTokenTimes(idToken) {
		return OIDCIdentity{}, errors.New("OIDC ID token validation failed")
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return OIDCIdentity{}, errors.New("OIDC claims are invalid")
	}
	identity := OIDCIdentity{
		Subject:   idToken.Subject,
		SessionID: stringValue(claims["sid"]),
		Username:  stringValue(claims[c.claimMap["username"]]),
		Email:     stringValue(claims[c.claimMap["email"]]),
		Name:      stringValue(claims[c.claimMap["name"]]),
		Groups:    stringList(claims[c.claimMap["groups"]]),
	}
	if identity.Subject == "" || len(identity.Subject) > 255 {
		return OIDCIdentity{}, errors.New("OIDC subject is invalid")
	}
	return identity, nil
}

func (c *OIDCClient) validTokenTimes(token *oidc.IDToken) bool {
	now := time.Now()
	if token.Expiry.IsZero() || now.After(token.Expiry.Add(c.clockSkew)) || token.IssuedAt.IsZero() || token.IssuedAt.After(now.Add(c.clockSkew)) {
		return false
	}
	var claims map[string]any
	if err := token.Claims(&claims); err != nil {
		return false
	}
	if value, ok := claims["nbf"]; ok {
		seconds, valid := numericClaim(value)
		if !valid || now.Add(c.clockSkew).Before(time.Unix(seconds, 0)) {
			return false
		}
	}
	return true
}

func numericClaim(value any) (int64, bool) {
	switch number := value.(type) {
	case float64:
		return int64(number), number == float64(int64(number))
	case json.Number:
		parsed, err := strconv.ParseInt(string(number), 10, 64)
		return parsed, err == nil
	default:
		return 0, false
	}
}

func stringValue(value any) string {
	text, _ := value.(string)
	return strings.TrimSpace(text)
}

func stringList(value any) []string {
	values, ok := value.([]any)
	if !ok {
		if text, ok := value.(string); ok && text != "" {
			return []string{text}
		}
		return nil
	}
	result := make([]string, 0, len(values))
	for _, item := range values {
		if text, ok := item.(string); ok && text != "" {
			result = append(result, text)
		}
	}
	return result
}

func durationValue(value any, fallback time.Duration) time.Duration {
	text, ok := value.(string)
	if !ok || text == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(text)
	if err != nil {
		return fallback
	}
	return parsed
}

func hasValue(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || strings.HasPrefix(host, "127.") || host == "::1"
}
