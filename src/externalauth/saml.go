package externalauth

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jonboulle/clockwork"
	gosaml2 "github.com/russellhaering/gosaml2"
	"github.com/russellhaering/gosaml2/types"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/webappsgo/redxt/src/common/urlutil"
	"github.com/webappsgo/redxt/src/retry"
)

const maxSAMLMetadataSize = 2 << 20

// SAMLIdentity contains only the claims used by external account mapping.
type SAMLIdentity struct {
	ExternalID string
	Username   string
	Email      string
	Name       string
	Groups     []string
	SessionID  string
	ExpiresAt  time.Time
}

// SAMLClient is one immutable SP instance built from a provider configuration.
type SAMLClient struct {
	sp        *gosaml2.SAMLServiceProvider
	provider  map[string]any
	idpIssuer string
	idpCerts  []*x509.Certificate
}

type samlSkewClock struct {
	clockwork.Clock
	skew time.Duration
}

func (c samlSkewClock) Now() time.Time { return c.Clock.Now().Add(-c.skew) }

// NewSAMLClient validates IdP metadata and constructs the provider's SP instance.
func NewSAMLClient(ctx context.Context, provider map[string]any) (*SAMLClient, error) {
	return NewSAMLClientWithConfigDir(ctx, provider, "")
}

// NewSAMLClientWithConfigDir resolves operator certificate paths under ssl/.
func NewSAMLClientWithConfigDir(ctx context.Context, provider map[string]any, configDir string) (*SAMLClient, error) {
	if provider == nil {
		return nil, errors.New("invalid SAML provider")
	}
	issuer := stringValue(provider["sp_entity_id"])
	acsURL := stringValue(provider["acs_url"])
	metadataXML := stringValue(provider["idp_metadata_xml"])
	metadataURL := stringValue(provider["idp_metadata_url"])
	if issuer == "" || !validSAMLURL(issuer) || acsURL == "" || !validSAMLURL(acsURL) || (metadataXML == "") == (metadataURL == "") {
		return nil, errors.New("invalid SAML provider configuration")
	}
	if metadataXML == "" {
		var err error
		metadataXML, err = fetchSAMLMetadata(ctx, metadataURL)
		if err != nil {
			return nil, err
		}
	}
	if len(metadataXML) == 0 || len(metadataXML) > maxSAMLMetadataSize {
		return nil, errors.New("SAML metadata size is invalid")
	}
	var metadata types.EntityDescriptor
	if err := xml.Unmarshal([]byte(metadataXML), &metadata); err != nil || metadata.EntityID == "" || metadata.IDPSSODescriptor == nil {
		return nil, errors.New("SAML IdP metadata is invalid")
	}
	var ssoURL string
	for _, endpoint := range metadata.IDPSSODescriptor.SingleSignOnServices {
		if endpoint.Binding == gosaml2.BindingHttpRedirect && validSAMLURL(endpoint.Location) {
			ssoURL = endpoint.Location
			break
		}
	}
	if ssoURL == "" {
		return nil, errors.New("SAML IdP metadata has no valid Redirect SSO endpoint")
	}
	sloURL := stringValue(provider["idp_slo_url"])
	if sloURL == "" && metadata.IDPSSODescriptor != nil {
		for _, endpoint := range metadata.IDPSSODescriptor.SingleLogoutServices {
			if endpoint.Binding == gosaml2.BindingHttpRedirect && validSAMLURL(endpoint.Location) {
				sloURL = endpoint.Location
				break
			}
		}
	}
	certificates, err := samlSigningCertificates(metadata.IDPSSODescriptor.KeyDescriptors)
	if err != nil || len(certificates) == 0 {
		return nil, errors.New("SAML IdP metadata has no valid signing certificate")
	}
	spCert, spKey, err := samlSPKeyPair(provider, configDir)
	if err != nil {
		return nil, err
	}
	nameIDFormat := stringValue(provider["nameid_format"])
	if nameIDFormat == "" {
		nameIDFormat = gosaml2.NameIdFormatPersistent
	}
	clockSkew := durationValue(provider["clock_skew"], 2*time.Minute)
	if clockSkew < 0 || clockSkew > 10*time.Minute {
		return nil, errors.New("invalid SAML clock skew")
	}
	sp := &gosaml2.SAMLServiceProvider{
		IdentityProviderSSOURL:      ssoURL,
		IdentityProviderSSOBinding:  gosaml2.BindingHttpRedirect,
		IdentityProviderIssuer:      metadata.EntityID,
		IdentityProviderSLOURL:      sloURL,
		IdentityProviderSLOBinding:  gosaml2.BindingHttpRedirect,
		AssertionConsumerServiceURL: acsURL,
		ServiceProviderSLOURL:       strings.TrimSuffix(acsURL, "/acs") + "/slo/callback",
		ServiceProviderIssuer:       issuer,
		AudienceURI:                 issuer,
		SignAuthnRequests:           boolSAMLValue(provider["sign_requests"], true),
		NameIdFormat:                nameIDFormat,
		Clock:                       dsig.NewFakeClock(samlSkewClock{Clock: clockwork.NewRealClock(), skew: clockSkew}),
		IDPCertificateStore:         &dsig.MemoryX509CertificateStore{Roots: certificates},
	}
	pair, pairErr := tls.X509KeyPair(spCert, spKey)
	if pairErr != nil || len(pair.Certificate) == 0 {
		return nil, errors.New("invalid SAML SP certificate pair")
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("invalid SAML SP signing key")
	}
	keyStore := &gosaml2.KeyStore{Signer: signer, Cert: pair.Certificate[0]}
	if err := sp.SetSPKeyStore(keyStore); err != nil {
		return nil, errors.New("invalid SAML SP key store")
	}
	if err := sp.SetSPSigningKeyStore(keyStore); err != nil {
		return nil, errors.New("invalid SAML SP signing key")
	}
	return &SAMLClient{sp: sp, provider: provider, idpIssuer: metadata.EntityID, idpCerts: certificates}, nil
}

// LogoutURL creates a signed SP-initiated Redirect-binding LogoutRequest.
func (c *SAMLClient) LogoutURL(relayState, nameID, sessionIndex string) (string, string, error) {
	if c == nil || c.sp == nil || c.sp.IdentityProviderSLOURL == "" || relayState == "" || nameID == "" || sessionIndex == "" {
		return "", "", errors.New("SAML single logout is unavailable")
	}
	document, err := c.sp.BuildLogoutRequestDocument(nameID, sessionIndex)
	if err != nil {
		return "", "", errors.New("SAML LogoutRequest could not be built")
	}
	requestID := document.Root().SelectAttrValue("ID", "")
	logoutURL, err := c.sp.BuildLogoutURLRedirect(relayState, document)
	if err != nil || requestID == "" {
		return "", "", errors.New("SAML logout redirect could not be built")
	}
	return logoutURL, requestID, nil
}

// ValidateLogoutRequest verifies a signed IdP-initiated logout request.
func (c *SAMLClient) ValidateLogoutRequest(encoded string) (*gosaml2.LogoutRequest, error) {
	if c == nil || c.sp == nil || encoded == "" {
		return nil, errors.New("invalid SAML logout request")
	}
	request, err := c.sp.ValidateEncodedLogoutRequestPOST(encoded)
	if err != nil || request.Issuer == nil || request.Issuer.Value != c.idpIssuer || request.NameID == nil || request.NameID.Value == "" {
		return nil, errors.New("SAML logout request validation failed")
	}
	return request, nil
}

// ValidateLogoutResponse verifies a signed IdP response to an SP logout request.
func (c *SAMLClient) ValidateLogoutResponse(encoded, expectedRequestID string) error {
	if c == nil || c.sp == nil || encoded == "" || expectedRequestID == "" {
		return errors.New("invalid SAML logout response")
	}
	response, err := c.sp.ValidateEncodedLogoutResponsePOST(encoded)
	if err != nil || response.Issuer == nil || response.Issuer.Value != c.idpIssuer || response.InResponseTo != expectedRequestID || response.Status == nil || response.Status.StatusCode == nil || response.Status.StatusCode.Value != gosaml2.StatusCodeSuccess {
		return errors.New("SAML logout response validation failed")
	}
	return nil
}

// ValidateLogoutResponseRedirect verifies a signed Redirect-binding response.
func (c *SAMLClient) ValidateLogoutResponseRedirect(encoded, expectedRequestID, signatureAlgorithm, signature, signedQuery string) error {
	if c == nil || c.sp == nil || encoded == "" || expectedRequestID == "" || signedQuery == "" {
		return errors.New("invalid SAML logout response")
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return errors.New("SAML logout response signature is invalid")
	}
	digest := sha256.Sum256([]byte(signedQuery))
	if signatureAlgorithm != "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" && signatureAlgorithm != "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" {
		return errors.New("unsupported SAML logout signature algorithm")
	}
	verified := false
	for _, certificate := range c.idpCerts {
		key, ok := certificate.PublicKey.(*rsa.PublicKey)
		if signatureAlgorithm == "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" && ok && rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) == nil {
			verified = true
			break
		}
	}
	if !verified {
		for _, certificate := range c.idpCerts {
			key, ok := certificate.PublicKey.(*ecdsa.PublicKey)
			if signatureAlgorithm == "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" && ok && ecdsa.VerifyASN1(key, digest[:], sig) {
				verified = true
				break
			}
		}
	}
	if !verified {
		return errors.New("SAML logout response signature validation failed")
	}
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return errors.New("SAML logout response is invalid")
	}
	reader := flate.NewReader(bytes.NewReader(compressed))
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, maxSAMLMetadataSize))
	if err != nil || len(data) == 0 || len(data) >= maxSAMLMetadataSize {
		return errors.New("SAML logout response is invalid")
	}
	var response types.LogoutResponse
	if xml.Unmarshal(data, &response) != nil || c.sp.ValidateDecodedLogoutResponse(&response) != nil || response.Issuer == nil || response.Issuer.Value != c.idpIssuer || response.InResponseTo != expectedRequestID {
		return errors.New("SAML logout response validation failed")
	}
	return nil
}

// LogoutResponsePOST creates the signed POST-binding reply to IdP logout.
func (c *SAMLClient) LogoutResponsePOST(relayState, requestID string) ([]byte, error) {
	if c == nil || c.sp == nil || requestID == "" {
		return nil, errors.New("invalid SAML logout response")
	}
	document, err := c.sp.BuildLogoutResponseDocument(gosaml2.StatusCodeSuccess, requestID)
	if err != nil {
		return nil, errors.New("SAML LogoutResponse could not be built")
	}
	return c.sp.BuildLogoutResponseBodyPostFromDocument(relayState, document)
}

// Metadata returns public SP metadata XML for IdP configuration.
func (c *SAMLClient) Metadata() ([]byte, error) {
	if c == nil || c.sp == nil {
		return nil, errors.New("SAML provider is unavailable")
	}
	var metadata *types.EntityDescriptor
	var err error
	if c.sp.IdentityProviderSLOURL != "" {
		metadata, err = c.sp.MetadataWithSLO(24)
	} else {
		metadata, err = c.sp.Metadata()
	}
	if err != nil {
		return nil, errors.New("SAML SP metadata could not be built")
	}
	data, err := xml.Marshal(metadata)
	if err != nil {
		return nil, errors.New("SAML SP metadata could not be encoded")
	}
	return append([]byte(xml.Header), data...), nil
}

// AuthorizationURL creates a signed Redirect-binding AuthnRequest.
func (c *SAMLClient) AuthorizationURL(relayState string) (string, string, error) {
	if c == nil || c.sp == nil || relayState == "" {
		return "", "", errors.New("invalid SAML login request")
	}
	document, err := c.sp.BuildAuthRequestDocument()
	if err != nil {
		return "", "", errors.New("SAML AuthnRequest could not be built")
	}
	requestID := document.Root().SelectAttrValue("ID", "")
	if requestID == "" {
		return "", "", errors.New("SAML AuthnRequest has no ID")
	}
	authURL, err := c.sp.BuildAuthURLFromDocument(relayState, document)
	if err != nil {
		return "", "", errors.New("SAML redirect could not be built")
	}
	return authURL, requestID, nil
}

// ValidateResponse verifies signatures and SAML conditions before exposing claims.
func (c *SAMLClient) ValidateResponse(encodedResponse, expectedRequestID string, allowIDPInitiated bool) (SAMLIdentity, string, error) {
	if c == nil || c.sp == nil || encodedResponse == "" {
		return SAMLIdentity{}, "", errors.New("invalid SAML response")
	}
	response, err := c.sp.ValidateEncodedResponse(encodedResponse)
	if err != nil || response == nil || len(response.Assertions) == 0 {
		return SAMLIdentity{}, "", errors.New("SAML response validation failed")
	}
	info, err := c.sp.RetrieveAssertionInfo(encodedResponse)
	if err != nil || info == nil || len(info.Assertions) == 0 || info.NameID == "" || info.WarningInfo == nil || info.WarningInfo.InvalidTime || info.WarningInfo.NotInAudience {
		return SAMLIdentity{}, "", errors.New("SAML assertion validation failed")
	}
	assertion := info.Assertions[0]
	if assertion.Issuer == nil || assertion.Issuer.Value != c.idpIssuer {
		return SAMLIdentity{}, "", errors.New("SAML assertion issuer is invalid")
	}
	if !response.SignatureValidated && !assertion.SignatureValidated {
		return SAMLIdentity{}, "", errors.New("unsigned SAML response and assertion")
	}
	if response.Destination != c.sp.AssertionConsumerServiceURL {
		return SAMLIdentity{}, "", errors.New("SAML response destination is invalid")
	}
	if assertion.Conditions == nil || len(assertion.Conditions.AudienceRestrictions) == 0 {
		return SAMLIdentity{}, "", errors.New("SAML assertion audience is missing")
	}
	expiresAt, err := time.Parse(time.RFC3339, assertion.Conditions.NotOnOrAfter)
	if err != nil {
		return SAMLIdentity{}, "", errors.New("SAML assertion expiry is invalid")
	}
	expiresAt = expiresAt.Add(durationValue(c.provider["clock_skew"], 2*time.Minute))
	assertionRequestID := ""
	if assertion.Subject != nil && assertion.Subject.SubjectConfirmation != nil && assertion.Subject.SubjectConfirmation.SubjectConfirmationData != nil {
		assertionRequestID = assertion.Subject.SubjectConfirmation.SubjectConfirmationData.InResponseTo
	}
	if expectedRequestID == "" {
		if !allowIDPInitiated || response.InResponseTo != "" || assertionRequestID != "" {
			return SAMLIdentity{}, "", errors.New("unsolicited SAML response is not allowed")
		}
	} else if response.InResponseTo != expectedRequestID || assertionRequestID != expectedRequestID {
		return SAMLIdentity{}, "", errors.New("SAML response does not match the login request")
	}
	attributes, _ := c.provider["attribute_mapping"].(map[string]any)
	username := info.Values.Get(stringValue(attributes["username"]))
	email := info.Values.Get(stringValue(attributes["email"]))
	name := info.Values.Get(stringValue(attributes["name"]))
	externalID := info.Values.Get(stringValue(attributes["external_id"]))
	if externalID == "" {
		if info.NameIDFormat == gosaml2.NameIdFormatPersistent || info.NameIDFormat == "" {
			externalID = info.NameID
		} else {
			return SAMLIdentity{}, "", errors.New("SAML stable external identity is unavailable")
		}
	}
	if externalID == "" || len(externalID) > 255 {
		return SAMLIdentity{}, "", errors.New("SAML external identity is invalid")
	}
	identity := SAMLIdentity{ExternalID: externalID, Username: username, Email: email, Name: name, SessionID: info.SessionIndex, ExpiresAt: expiresAt}
	identity.Groups = info.Values.GetAll(stringValue(attributes["groups"]))
	return identity, assertion.ID, nil
}

func samlSigningCertificates(descriptors []types.KeyDescriptor) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for _, descriptor := range descriptors {
		if descriptor.Use != "signing" && descriptor.Use != "" {
			continue
		}
		for _, encoded := range descriptor.KeyInfo.X509Data.X509Certificates {
			der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded.Data))
			if err != nil {
				return nil, errors.New("invalid SAML signing certificate encoding")
			}
			certificate, err := x509.ParseCertificate(der)
			if err != nil || time.Now().Before(certificate.NotBefore) || time.Now().After(certificate.NotAfter) {
				return nil, errors.New("invalid or expired SAML signing certificate")
			}
			certificates = append(certificates, certificate)
		}
	}
	return certificates, nil
}

func samlSPKeyPair(provider map[string]any, configDir string) ([]byte, []byte, error) {
	certificate := stringValue(provider["sp_certificate_pem"])
	privateKey := stringValue(provider["sp_private_key_pem"])
	if certificate == "" || privateKey == "" {
		certPath := stringValue(provider["sp_cert_path"])
		keyPath := stringValue(provider["sp_key_path"])
		if certPath == "" || keyPath == "" || certificate != "" || privateKey != "" {
			return nil, nil, errors.New("SAML SP certificate pair is incomplete")
		}
		certPath, err := samlCertificatePath(configDir, certPath)
		if err != nil {
			return nil, nil, err
		}
		keyPath, err = samlCertificatePath(configDir, keyPath)
		if err != nil {
			return nil, nil, err
		}
		certBytes, err := readRegularSAMLFile(certPath, false)
		if err != nil {
			return nil, nil, errors.New("SAML SP certificate file is unavailable")
		}
		keyBytes, err := readRegularSAMLFile(keyPath, true)
		if err != nil {
			return nil, nil, errors.New("SAML SP private key file is unavailable")
		}
		return certBytes, keyBytes, nil
	}
	if block, _ := pem.Decode([]byte(certificate)); block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, errors.New("SAML SP certificate is invalid")
	}
	return []byte(certificate), []byte(privateKey), nil
}

func samlCertificatePath(configDir, value string) (string, error) {
	if filepath.IsAbs(value) {
		return filepath.Clean(value), nil
	}
	if configDir == "" || value == "." || filepath.Clean(value) == ".." || strings.HasPrefix(filepath.Clean(value), ".."+string(filepath.Separator)) {
		return "", errors.New("invalid relative SAML certificate path")
	}
	return filepath.Join(configDir, "ssl", filepath.Clean(value)), nil
}

func readRegularSAMLFile(path string, private bool) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("SAML certificate path is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	after, err := file.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) || private && after.Mode().Perm() != 0o600 {
		return nil, errors.New("SAML certificate path changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil || len(data) > 1<<20 {
		return nil, errors.New("SAML certificate file is invalid or too large")
	}
	return data, nil
}

func fetchSAMLMetadata(ctx context.Context, rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return "", errors.New("SAML metadata URL must be public HTTPS")
	}
	client := urlutil.NewPublicHTTPSClient(10 * time.Second)
	defer client.CloseIdleConnections()
	var data []byte
	err = retry.DoHTTPRead(ctx, client, retry.DefaultPolicy(), func() (*http.Request, error) {
		request, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
		if requestErr == nil {
			request.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")
		}
		return request, requestErr
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("SAML metadata returned HTTP %d", response.StatusCode)
		}
		var readErr error
		data, readErr = io.ReadAll(io.LimitReader(response.Body, maxSAMLMetadataSize+1))
		if readErr != nil {
			return readErr
		}
		if len(data) > maxSAMLMetadataSize {
			return errors.New("SAML metadata response exceeds the size limit")
		}
		return nil
	})
	if err != nil {
		return "", errors.New("SAML metadata could not be fetched")
	}
	return string(data), nil
}

func validSAMLURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && parsed.Host != "" && parsed.User == nil && parsed.Fragment == "" &&
		(parsed.Scheme == "https" || parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()))
}

func boolSAMLValue(value any, fallback bool) bool {
	if typed, ok := value.(bool); ok {
		return typed
	}
	return fallback
}
