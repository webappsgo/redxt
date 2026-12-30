package handler

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/redxt/src/externalauth"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestSAMLStartHEADDoesNotCreateExternalAuthTransaction(t *testing.T) {
	ts, _, _ := newTestServerWithAdmin(t)
	configureSAMLHeadProvider(t, ts, false)

	head := samlStartRequest(t, ts, http.MethodHead)
	if head.Code != http.StatusFound || head.Header().Get("Location") == "" {
		t.Fatalf("SAML start HEAD = %d location=%q", head.Code, head.Header().Get("Location"))
	}
	assertSAMLTransactionCount(t, ts, 0)

	get := samlStartRequest(t, ts, http.MethodGet)
	if get.Code != http.StatusFound || get.Header().Get("Location") == "" {
		t.Fatalf("SAML start GET = %d location=%q", get.Code, get.Header().Get("Location"))
	}
	assertSAMLTransactionCount(t, ts, 1)
}

func TestSAMLLogoutStartHEADDoesNotEndSessionOrCreateTransaction(t *testing.T) {
	ts, _, _ := newTestServerWithAdmin(t)
	configureSAMLHeadProvider(t, ts, true)
	account, _, err := ts.svc.SyncExternalUser(context.Background(), service.ExternalUserInput{
		Source: "saml:corp", ExternalID: "saml-head-subject", Username: "saml-head-user", Role: "user", AutoRegister: true,
	})
	if err != nil {
		t.Fatalf("create SAML user: %v", err)
	}
	login, err := ts.svc.CompleteExternalLogin(context.Background(), account.ID, "127.0.0.1", "test", "saml:corp", "saml-head-session", "saml-head-subject")
	if err != nil {
		t.Fatalf("create SAML session: %v", err)
	}
	request := httptest.NewRequest(http.MethodHead, "https://example.test/server/auth/saml/corp/slo", nil)
	request.AddCookie(&http.Cookie{Name: ts.handler.SessionCookieName(), Value: login.SessionToken})
	head := httptest.NewRecorder()
	ts.handler.samlLogoutStart(head, request)
	if head.Code != http.StatusFound || head.Header().Get("Location") == "" || len(head.Result().Cookies()) != 0 {
		t.Fatalf("SAML logout HEAD = %d location=%q cookies=%v", head.Code, head.Header().Get("Location"), head.Result().Cookies())
	}
	assertSAMLTransactionCount(t, ts, 0)
	if _, _, err := ts.svc.ResolveSession(context.Background(), login.SessionToken); err != nil {
		t.Fatalf("HEAD ended the SAML session: %v", err)
	}

	getRequest := httptest.NewRequest(http.MethodGet, "https://example.test/server/auth/saml/corp/slo", nil)
	getRequest.AddCookie(&http.Cookie{Name: ts.handler.SessionCookieName(), Value: login.SessionToken})
	get := httptest.NewRecorder()
	ts.handler.samlLogoutStart(get, getRequest)
	if get.Code != http.StatusFound || get.Header().Get("Location") == "" {
		t.Fatalf("SAML logout GET = %d location=%q", get.Code, get.Header().Get("Location"))
	}
	assertSAMLSLOTransactionCount(t, ts, 1)
	if _, _, err := ts.svc.ResolveSession(context.Background(), login.SessionToken); err == nil {
		t.Fatal("GET did not end the SAML session")
	}
}

func configureSAMLHeadProvider(t *testing.T, ts *testServer, sloEnabled bool) {
	t.Helper()
	certificate, privateKey, err := externalauth.GenerateSAMLSPCertificate("redxt-sp", 365)
	if err != nil {
		t.Fatal(err)
	}
	idpCertificate, _, err := externalauth.GenerateSAMLSPCertificate("test-idp", 365)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(idpCertificate))
	if block == nil {
		t.Fatal("decode IdP certificate")
	}
	idpX509, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	metadata := fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test/entity"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/><SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/slo"/></IDPSSODescriptor></EntityDescriptor>`, base64.StdEncoding.EncodeToString(idpX509.Raw))
	ts.handler.config.Server.Auth.SAML.Enabled = true
	ts.handler.config.Server.Auth.SAML.Providers = []map[string]any{{
		"name": "corp", "enabled": true,
		"sp_entity_id":       "https://example.test/server/auth/saml/corp/metadata",
		"acs_url":            "https://example.test/server/auth/saml/corp/acs",
		"idp_metadata_xml":   metadata,
		"sp_certificate_pem": certificate, "sp_private_key_pem": privateKey,
		"slo_enabled": sloEnabled,
	}}
	ts.handler.publicURLs = urlvars.New(urlvars.Options{Listen: "127.0.0.1", Mode: mode.Development, SkipPublicIPDetection: true})
}

func samlStartRequest(t *testing.T, ts *testServer, method string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, "https://example.test/server/auth/saml/corp", nil)
	request.SetPathValue("provider", "corp")
	recorder := httptest.NewRecorder()
	ts.handler.samlStart(recorder, request)
	return recorder
}

func assertSAMLTransactionCount(t *testing.T, ts *testServer, want int) {
	t.Helper()
	var count int
	if err := ts.serverDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM external_auth_transactions WHERE kind = 'saml' AND provider = 'corp'`).Scan(&count); err != nil {
		t.Fatalf("count SAML transactions: %v", err)
	}
	if count != want {
		t.Fatalf("SAML transaction count = %d, want %d", count, want)
	}
}

func assertSAMLSLOTransactionCount(t *testing.T, ts *testServer, want int) {
	t.Helper()
	var count int
	if err := ts.serverDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM external_auth_transactions WHERE kind = 'saml_slo' AND provider = 'corp'`).Scan(&count); err != nil {
		t.Fatalf("count SAML SLO transactions: %v", err)
	}
	if count != want {
		t.Fatalf("SAML SLO transaction count = %d, want %d", count, want)
	}
}
