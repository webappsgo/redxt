package externalauth

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/url"
	"strings"
	"testing"
)

func TestSAMLClientBuildsSignedRequestAndMetadata(t *testing.T) {
	certificatePEM, privateKeyPEM, err := GenerateSAMLSPCertificate("corp", 365)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(certificatePEM))
	if block == nil {
		t.Fatal("generated certificate could not be decoded")
	}
	idpCertificatePEM, _, err := GenerateSAMLSPCertificate("idp", 365)
	if err != nil {
		t.Fatal(err)
	}
	idpBlock, _ := pem.Decode([]byte(idpCertificatePEM))
	if idpBlock == nil {
		t.Fatal("generated IdP certificate could not be decoded")
	}
	idpCertificate, err := x509.ParseCertificate(idpBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	metadata := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test/entity"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>` +
		base64.StdEncoding.EncodeToString(idpCertificate.Raw) + `</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>`
	client, err := NewSAMLClient(context.Background(), map[string]any{
		"sp_entity_id":       "https://app.example.test/server/auth/saml/corp/metadata",
		"acs_url":            "https://app.example.test/server/auth/saml/corp/acs",
		"idp_metadata_xml":   metadata,
		"sp_certificate_pem": certificatePEM,
		"sp_private_key_pem": privateKeyPEM,
		"sign_requests":      true,
	})
	if err != nil {
		t.Fatalf("NewSAMLClient() error = %v", err)
	}
	authURL, requestID, err := client.AuthorizationURL("opaque-relay-state")
	if err != nil {
		t.Fatalf("AuthorizationURL() error = %v", err)
	}
	parsed, err := url.Parse(authURL)
	if err != nil || parsed.Query().Get("SAMLRequest") == "" || parsed.Query().Get("RelayState") != "opaque-relay-state" || requestID == "" {
		t.Fatalf("AuthnRequest URL or ID invalid: %q, %q, %v", authURL, requestID, err)
	}
	spMetadata, err := client.Metadata()
	if err != nil {
		t.Fatalf("Metadata() error = %v", err)
	}
	if !strings.Contains(string(spMetadata), "EntityDescriptor") || !strings.Contains(string(spMetadata), "https://app.example.test/server/auth/saml/corp/acs") {
		t.Fatalf("SP metadata lacks expected entity and ACS endpoint: %s", spMetadata)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatalf("generated SP certificate is invalid: %v", err)
	}
}

func TestNewSAMLClientRejectsMissingCertificateAndUnsafeMetadataURL(t *testing.T) {
	for name, provider := range map[string]map[string]any{
		"missing SP certificate": {
			"sp_entity_id": "https://app.example.test/entity", "acs_url": "https://app.example.test/acs",
			"idp_metadata_xml": `<EntityDescriptor/>`,
		},
		"unsafe metadata URL": {
			"sp_entity_id": "https://app.example.test/entity", "acs_url": "https://app.example.test/acs",
			"idp_metadata_url": "http://127.0.0.1/metadata",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewSAMLClient(context.Background(), provider); err == nil {
				t.Fatal("NewSAMLClient() succeeded for invalid provider configuration")
			}
		})
	}
}
