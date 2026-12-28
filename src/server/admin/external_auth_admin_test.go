package admin

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/security"
)

func TestNewEnabledSAMLProviderGeneratesSecretBackedCertificate(t *testing.T) {
	providers, err := updateExternalAuthProviders("saml", nil, "", map[string]any{
		"name": "corp", "idp_metadata_xml": "<EntityDescriptor/>", "cert_expiry_days": json.Number("3650"),
	}, true)
	if err != nil {
		t.Fatalf("updateExternalAuthProviders() error = %v", err)
	}
	if len(providers) != 1 {
		t.Fatalf("provider count = %d, want 1", len(providers))
	}
	provider := providers[0]
	if provider["enabled"] != true || provider["auto_generate_cert"] != true {
		t.Fatalf("provider defaults = enabled:%v auto_generate_cert:%v", provider["enabled"], provider["auto_generate_cert"])
	}
	certificatePEM, _ := provider["sp_certificate_pem"].(string)
	privateKeyPEM, _ := provider["sp_private_key_pem"].(string)
	if err := externalauth.ValidateSAMLSPCertificatePair(certificatePEM, privateKeyPEM); err != nil {
		t.Fatalf("generated SAML certificate pair is invalid: %v", err)
	}
	if _, exposed := redactExternalAuthProvider("saml", provider)["sp_private_key_pem"]; exposed {
		t.Fatal("provider response exposed its generated private key")
	}
}

func TestSAMLProviderCertificateAPIRouteRegeneratesPair(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	encryptionKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Security.EncryptionKey = encryptionKey
	provider, err := updateExternalAuthProviders("saml", nil, "", map[string]any{
		"name": "corp", "idp_metadata_xml": "<EntityDescriptor/>",
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Auth.SAML.Providers = provider
	oldKey, _ := provider[0]["sp_private_key_pem"].(string)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = operatorToken
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/auth/saml/providers/corp/certificate"
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"mode":"generate"}`))
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("certificate generation status=%d body=%s", response.Code, response.Body.String())
	}
	newKey, _ := h.config.Server.Auth.SAML.Providers[0]["sp_private_key_pem"].(string)
	if newKey == "" || newKey == oldKey {
		t.Fatal("certificate route did not replace the SP keypair")
	}
	if strings.Contains(response.Body.String(), newKey) {
		t.Fatal("certificate route response exposed the SP private key")
	}
}

func TestLDAPProviderTestRouteRequiresCredentials(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = operatorToken
	h.config.Server.Auth.LDAP.Providers = []map[string]any{{
		"name": "corp", "enabled": true, "server": "ldap://localhost:389",
		"base_dn": "dc=example,dc=test", "user_filter": "(uid={username})", "tls_mode": "none",
	}}
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/auth/ldap/providers/corp/test"
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"username":""}`))
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("LDAP test route status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestSAMLProviderCertificateAPIRouteUploadsMatchedPair(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	encryptionKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Security.EncryptionKey = encryptionKey
	providers, err := updateExternalAuthProviders("saml", nil, "", map[string]any{
		"name": "corp", "idp_metadata_xml": "<EntityDescriptor/>",
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Auth.SAML.Providers = providers
	certificatePEM, privateKeyPEM, err := externalauth.GenerateSAMLSPCertificate("corp-upload", 365)
	if err != nil {
		t.Fatal(err)
	}
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = operatorToken
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/auth/saml/providers/corp/certificate"
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("mode", "upload"); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"certificate": certificatePEM, "private_key": privateKeyPEM} {
		part, err := writer.CreateFormFile(name, name+".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write([]byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, path, &body)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response := httptest.NewRecorder()
	api.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("certificate upload status=%d body=%s", response.Code, response.Body.String())
	}
	provider := h.config.Server.Auth.SAML.Providers[0]
	if provider["auto_generate_cert"] != false || provider["sp_cert_path"] == "" || provider["sp_key_path"] == "" {
		t.Fatalf("uploaded SAML pair was not configured as file-backed: %#v", provider)
	}
	if _, present := provider["sp_private_key_pem"]; present {
		t.Fatal("admin-supplied private key was stored as a generated secret")
	}
}

func TestExternalProviderSessionRevocationDefaultsToEnabled(t *testing.T) {
	if !revokeExternalProviderSessions(map[string]any{}) {
		t.Fatal("session revocation must default to enabled")
	}
	if !revokeExternalProviderSessions(map[string]any{"revoke_sessions_on_delete": true}) {
		t.Fatal("explicitly enabled session revocation was disabled")
	}
	if revokeExternalProviderSessions(map[string]any{"revoke_sessions_on_delete": false}) {
		t.Fatal("explicitly disabled session revocation was enabled")
	}
}

func TestParseExternalAuthBooleanUsesSharedBooleanValues(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
		bad   bool
	}{
		{value: "affirmative", want: true},
		{value: "  SURE ", want: true},
		{value: "never", want: false},
		{value: "none", bad: true},
	} {
		got, err := parseExternalAuthValue("bool", test.value)
		if (err != nil) != test.bad {
			t.Fatalf("parseExternalAuthValue(%q) error = %v, want error %v", test.value, err, test.bad)
		}
		if !test.bad && got != test.want {
			t.Errorf("parseExternalAuthValue(%q) = %v, want %v", test.value, got, test.want)
		}
	}
}

func TestCompleteExternalAPILoginReturnsSessionCredential(t *testing.T) {
	_, svc, _ := newTestHandler(t, nil)
	passwordHash, err := security.HashPassword("Fallback-password-9!")
	if err != nil {
		t.Fatal(err)
	}
	account, created, err := svc.SyncExternalAdmin(t.Context(), ExternalAdminInput{
		Source: "oidc:corp", ExternalID: "subject-123", Username: "native-admin",
		PasswordHash: passwordHash, Groups: []string{"admins"}, AdminMatch: true,
	})
	if err != nil || !created {
		t.Fatalf("create external admin = %#v, %v, %v", account, created, err)
	}
	token, loggedIn, partial, err := svc.CompleteExternalAPILogin(t.Context(), account.ID, "127.0.0.1", "test", "oidc:corp", "", "subject-123")
	if err != nil || partial || loggedIn.ID != account.ID || token == "" || strings.HasPrefix(token, "adm_") {
		t.Fatalf("external API login = token-prefix %q, account %#v, partial %v, error %v", token[:min(len(token), 4)], loggedIn, partial, err)
	}
	var active int
	if err := svc.ServerDB().QueryRow(`SELECT COUNT(*) FROM admin_sessions WHERE admin_id = ? AND session_hash = ?`, account.ID, security.HashToken(token)).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Fatalf("active external admin API-mode session count = %d, want 1", active)
	}
}

func TestExternalAuthProviderAPICRUDRedactsSecrets(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	encryptionKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Security.EncryptionKey = encryptionKey
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = operatorToken
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/auth/oidc/providers"
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+operatorToken)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	created := request(http.MethodPost, base, `{"name":"corp","display_name":"Corporate login","issuer":"https://id.example.test","client_id":"redxt"}`)
	if created.Code != http.StatusCreated || h.config.Server.Auth.OIDC.Providers[0]["name"] != "corp" {
		t.Fatalf("create OIDC provider status=%d body=%s", created.Code, created.Body.String())
	}
	providersURL := base + "/corp"
	read := request(http.MethodGet, providersURL, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"name": "corp"`) {
		t.Fatalf("read OIDC provider status=%d body=%s", read.Code, read.Body.String())
	}
	h.config.Server.Auth.OIDC.Providers[0]["client_secret"] = "secret-value"
	read = request(http.MethodGet, providersURL, "")
	if read.Code != http.StatusOK || strings.Contains(read.Body.String(), "secret-value") || strings.Contains(read.Body.String(), "client_secret") {
		t.Fatalf("OIDC provider response exposed a secret: status=%d body=%s", read.Code, read.Body.String())
	}
	updated := request(http.MethodPatch, providersURL, `{"display_name":"Updated login"}`)
	if updated.Code != http.StatusOK || h.config.Server.Auth.OIDC.Providers[0]["display_name"] != "Updated login" || h.config.Server.Auth.OIDC.Providers[0]["client_secret"] != "secret-value" {
		t.Fatalf("update OIDC provider status=%d provider=%#v body=%s", updated.Code, h.config.Server.Auth.OIDC.Providers[0], updated.Body.String())
	}
	removed := request(http.MethodDelete, providersURL, "")
	if removed.Code != http.StatusOK || len(h.config.Server.Auth.OIDC.Providers) != 0 {
		t.Fatalf("delete OIDC provider status=%d providers=%#v body=%s", removed.Code, h.config.Server.Auth.OIDC.Providers, removed.Body.String())
	}
}

func TestExternalAuthProviderAdminPagesRenderAndRemoveByTypedName(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	encryptionKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Security.EncryptionKey = encryptionKey
	session := createAdmin(t, svc, setupToken)
	h.config.Server.Auth.LDAP.Providers = []map[string]any{{"name": "directory", "display_name": "Office directory", "enabled": true, "bind_password": "hidden"}}
	web := h.Web()
	base := h.config.AdminBasePath() + "/security/auth/ldap"
	pageRequest := httptest.NewRequest(http.MethodGet, base+"/directory", nil)
	pageRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	web.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="bind_password"`) || strings.Contains(page.Body.String(), "hidden\" value") {
		t.Fatalf("LDAP provider detail status=%d body=%s", page.Code, page.Body.String())
	}
	listRequest := httptest.NewRequest(http.MethodGet, base, nil)
	listRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	list := httptest.NewRecorder()
	web.ServeHTTP(list, listRequest)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "directory") || !strings.Contains(list.Body.String(), "/security/auth/ldap/new") {
		t.Fatalf("LDAP provider list status=%d body=%s", list.Code, list.Body.String())
	}
	newRequest := httptest.NewRequest(http.MethodGet, base+"/new", nil)
	newRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	newPage := httptest.NewRecorder()
	web.ServeHTTP(newPage, newRequest)
	if newPage.Code != http.StatusOK || !strings.Contains(newPage.Body.String(), `name="server"`) {
		t.Fatalf("LDAP provider new page status=%d body=%s", newPage.Code, newPage.Body.String())
	}
	cookies := page.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Value == "" {
		t.Fatal("LDAP provider detail did not issue a CSRF cookie")
	}
	csrfCookie := cookies[0]
	newCookie := newPage.Result().Cookies()
	if len(newCookie) == 0 || newCookie[0].Value == "" {
		t.Fatal("LDAP provider new page did not issue a CSRF cookie")
	}
	createForm := url.Values{
		"csrf_token": {newCookie[0].Value}, "name": {"branch"}, "server": {"ldaps://ldap.example.test:636"},
		"base_dn": {"dc=example,dc=test"}, "user_filter": {"(uid={username})"},
	}
	create := httptest.NewRequest(http.MethodPost, base+"/new", strings.NewReader(createForm.Encode()))
	create.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	create.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	create.AddCookie(newCookie[0])
	created := httptest.NewRecorder()
	web.ServeHTTP(created, create)
	if created.Code != http.StatusSeeOther || len(h.config.Server.Auth.LDAP.Providers) != 2 {
		t.Fatalf("create LDAP provider status=%d providers=%#v body=%s", created.Code, h.config.Server.Auth.LDAP.Providers, created.Body.String())
	}
	removeForm := url.Values{"csrf_token": {csrfCookie.Value}, "confirm": {"directory"}}
	remove := httptest.NewRequest(http.MethodPost, base+"/directory/remove", strings.NewReader(removeForm.Encode()))
	remove.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	remove.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	remove.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	web.ServeHTTP(response, remove)
	if response.Code != http.StatusSeeOther || len(h.config.Server.Auth.LDAP.Providers) != 1 || h.config.Server.Auth.LDAP.Providers[0]["name"] != "branch" {
		t.Fatalf("remove LDAP provider status=%d providers=%#v body=%s", response.Code, h.config.Server.Auth.LDAP.Providers, response.Body.String())
	}
}
