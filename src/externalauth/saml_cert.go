package externalauth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"time"
)

const maxGeneratedSAMLValidityDays = 36500

// EnsureSAMLSPCertificate owns creation and validation of an enabled provider's
// generated SP keypair. Existing pairs are retained so repeated saves are safe.
func EnsureSAMLSPCertificate(provider map[string]any) error {
	enabled, _ := provider["enabled"].(bool)
	autoGenerate, _ := provider["auto_generate_cert"].(bool)
	if !enabled || !autoGenerate {
		return nil
	}
	certificatePEM, _ := provider["sp_certificate_pem"].(string)
	privateKeyPEM, _ := provider["sp_private_key_pem"].(string)
	if certificatePEM != "" || privateKeyPEM != "" {
		if certificatePEM == "" || privateKeyPEM == "" {
			return errors.New("external auth: SAML SP certificate pair is incomplete")
		}
		return ValidateSAMLSPCertificatePair(certificatePEM, privateKeyPEM)
	}
	days, ok := samlCertificateExpiryDays(provider["cert_expiry_days"])
	if !ok {
		if provider["cert_expiry_days"] == nil {
			days = 3650
		} else {
			return errors.New("external auth: SAML certificate expiry is invalid")
		}
	}
	name, _ := provider["name"].(string)
	certificatePEM, privateKeyPEM, err := GenerateSAMLSPCertificate(name, days)
	if err != nil {
		return err
	}
	provider["sp_certificate_pem"] = certificatePEM
	provider["sp_private_key_pem"] = privateKeyPEM
	return nil
}

// GenerateSAMLSPCertificate creates a self-signed RSA signing certificate.
func GenerateSAMLSPCertificate(name string, validityDays int) (string, string, error) {
	if name == "" || validityDays < 1 || validityDays > maxGeneratedSAMLValidityDays {
		return "", "", errors.New("external auth: invalid SAML certificate identity or validity")
	}
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", errors.New("external auth: generate SAML SP private key")
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", errors.New("external auth: generate SAML SP certificate serial")
	}
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(validityDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return "", "", errors.New("external auth: create SAML SP certificate")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return "", "", errors.New("external auth: encode SAML SP private key")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return string(certificate), string(privateKeyPEM), nil
}

// ValidateSAMLSPCertificatePair rejects malformed or mismatched PEM material.
func ValidateSAMLSPCertificatePair(certificatePEM, privateKeyPEM string) error {
	certificateBlock, _ := pem.Decode([]byte(certificatePEM))
	keyBlock, _ := pem.Decode([]byte(privateKeyPEM))
	if certificateBlock == nil || certificateBlock.Type != "CERTIFICATE" || keyBlock == nil {
		return errors.New("external auth: invalid SAML SP certificate pair")
	}
	certificate, err := x509.ParseCertificate(certificateBlock.Bytes)
	if err != nil {
		return errors.New("external auth: invalid SAML SP certificate")
	}
	var publicKey any
	switch keyBlock.Type {
	case "PRIVATE KEY":
		key, parseErr := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if parseErr != nil {
			return errors.New("external auth: invalid SAML SP private key")
		}
		privateKey, ok := key.(crypto.Signer)
		if !ok {
			return errors.New("external auth: unsupported SAML SP private key")
		}
		publicKey = privateKey.Public()
	case "RSA PRIVATE KEY":
		key, parseErr := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if parseErr != nil {
			return errors.New("external auth: invalid SAML SP private key")
		}
		publicKey = &key.PublicKey
	default:
		return errors.New("external auth: unsupported SAML SP private key format")
	}
	certificateKey, err := x509.MarshalPKIXPublicKey(certificate.PublicKey)
	if err != nil {
		return errors.New("external auth: invalid SAML SP certificate public key")
	}
	privateKey, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil || string(certificateKey) != string(privateKey) {
		return errors.New("external auth: SAML SP certificate does not match its private key")
	}
	return nil
}

func samlCertificateExpiryDays(value any) (int, bool) {
	switch days := value.(type) {
	case int:
		return days, true
	case json.Number:
		parsed, err := days.Int64()
		if err != nil || int64(int(parsed)) != parsed {
			return 0, false
		}
		return int(parsed), true
	default:
		return 0, false
	}
}
