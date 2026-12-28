package externalauth

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"
)

func TestEnsureSAMLSPCertificateCreatesAndPreservesPair(t *testing.T) {
	provider := map[string]any{
		"name": "corp", "enabled": true, "auto_generate_cert": true, "cert_expiry_days": 3650,
	}
	if err := EnsureSAMLSPCertificate(provider); err != nil {
		t.Fatalf("EnsureSAMLSPCertificate() error = %v", err)
	}
	certificatePEM, _ := provider["sp_certificate_pem"].(string)
	privateKeyPEM, _ := provider["sp_private_key_pem"].(string)
	if err := ValidateSAMLSPCertificatePair(certificatePEM, privateKeyPEM); err != nil {
		t.Fatalf("generated certificate pair is invalid: %v", err)
	}
	block, _ := pem.Decode([]byte(certificatePEM))
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse generated certificate: %v", err)
	}
	if certificate.Subject.CommonName != "corp" || certificate.NotAfter.Sub(certificate.NotBefore) < 3649*24*time.Hour {
		t.Fatalf("generated certificate identity or lifetime is wrong: subject=%q lifetime=%s", certificate.Subject.CommonName, certificate.NotAfter.Sub(certificate.NotBefore))
	}
	if err := EnsureSAMLSPCertificate(provider); err != nil {
		t.Fatalf("repeat EnsureSAMLSPCertificate() error = %v", err)
	}
	if got := provider["sp_certificate_pem"]; got != certificatePEM {
		t.Fatal("generated certificate changed on a repeated ensure")
	}
	if got := provider["sp_private_key_pem"]; got != privateKeyPEM {
		t.Fatal("generated private key changed on a repeated ensure")
	}
}

func TestEnsureSAMLSPCertificateAcceptsJSONExpiryAndRejectsInvalidPairs(t *testing.T) {
	provider := map[string]any{
		"name": "json-provider", "enabled": true, "auto_generate_cert": true,
		"cert_expiry_days": json.Number("365"),
	}
	if err := EnsureSAMLSPCertificate(provider); err != nil {
		t.Fatalf("EnsureSAMLSPCertificate() with JSON expiry error = %v", err)
	}
	if err := EnsureSAMLSPCertificate(map[string]any{
		"enabled": true, "auto_generate_cert": true, "sp_private_key_pem": "present",
	}); err == nil {
		t.Fatal("incomplete certificate pair was accepted")
	}
	firstCert, _, err := GenerateSAMLSPCertificate("first", 365)
	if err != nil {
		t.Fatal(err)
	}
	_, secondKey, err := GenerateSAMLSPCertificate("second", 365)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSAMLSPCertificatePair(firstCert, secondKey); err == nil {
		t.Fatal("mismatched certificate and private key were accepted")
	}
}
