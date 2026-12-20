package ssl

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/urlvars"

	"github.com/go-acme/lego/v5/challenge"
	"golang.org/x/crypto/acme"
)

// StagingDirectoryURL is the Let's Encrypt staging ACME directory, used when
// server.ssl.letsencrypt.staging is true. Its certificates are untrusted by
// browsers but are not subject to production rate limits.
const StagingDirectoryURL = "https://acme-staging-v02.api.letsencrypt.org/directory"

// ChallengePathPrefix is the URL prefix an HTTP-01 responder serves.
const ChallengePathPrefix = "/.well-known/acme-challenge/"

// acmeUserAgent identifies redxt to the CA, as recommended for tools using
// the low-level ACME client.
const acmeUserAgent = "redxt"

// ecPrivateKeyPEMType is the PEM block type for the SEC 1 EC keys redxt
// writes for both ACME accounts and issued certificates.
const ecPrivateKeyPEMType = "EC PRIVATE KEY"

// certificatePEMType is the PEM block type of an X.509 certificate.
const certificatePEMType = "CERTIFICATE"

// DirectoryURL returns the ACME directory endpoint issuance runs against.
func (m *Manager) DirectoryURL() string {
	if m.cfg.LetsEncrypt.Staging {
		return StagingDirectoryURL
	}
	return acme.LetsEncryptURL
}

// AccountKeyPath returns the file holding the ACME account key. Staging and
// production keep separate accounts because the two directories do not share
// registrations.
func (m *Manager) AccountKeyPath() string {
	environment := "production"
	if m.cfg.LetsEncrypt.Staging {
		environment = "staging"
	}
	return filepath.Join(m.locator.SSLRoot, "accounts", environment, "account.key")
}

// Issue obtains a certificate for the manager's own FQDN and installs it.
func (m *Manager) Issue(ctx context.Context) (*Certificate, error) {
	return m.IssueFor(ctx, m.fqdn)
}

// IssueFor obtains a certificate for fqdn from the configured ACME directory,
// writes it into the app-managed tree as fullchain.pem and privkey.pem, and
// installs it when fqdn is the manager's own hostname.
func (m *Manager) IssueFor(ctx context.Context, fqdn string) (*Certificate, error) {
	return m.issueFor(ctx, fqdn, m.challenge, nil, true)
}

// IssueForWithChallenge obtains a certificate without writing certificate
// files; the caller stores the returned material in its encrypted domain row.
func (m *Manager) IssueForWithChallenge(ctx context.Context, fqdn string, challengeType ChallengeType, dnsProvider challenge.Provider) (*Certificate, error) {
	return m.issueFor(ctx, fqdn, challengeType, dnsProvider, false)
}

func (m *Manager) issueFor(ctx context.Context, fqdn string, challengeType ChallengeType, dnsProvider challenge.Provider, persist bool) (*Certificate, error) {
	host := normalizeHost(fqdn)
	if host == "" {
		return nil, ErrNoFQDN
	}
	wildcard := strings.HasPrefix(host, "*.")
	hostForValidation := strings.TrimPrefix(host, "*.")
	if wildcard && challengeType != ChallengeDNS01 {
		return nil, fmt.Errorf("%w: wildcard certificates require dns-01", ErrInvalidChallenge)
	}
	if !m.cfg.LetsEncrypt.Enabled {
		return nil, ErrACMEDisabled
	}
	if !urlvars.IsValidSSLHost(hostForValidation) {
		return nil, fmt.Errorf("%w: %q", ErrHostNotEligible, host)
	}
	if challengeType != ChallengeHTTP01 && challengeType != ChallengeTLSALPN01 && challengeType != ChallengeDNS01 {
		return nil, fmt.Errorf("%w: %q", ErrInvalidChallenge, challengeType)
	}
	if challengeType == ChallengeDNS01 && dnsProvider == nil {
		if m.challenge != ChallengeDNS01 {
			return nil, fmt.Errorf("ssl: DNS-01 provider is required")
		}
		provider, providerErr := NewDNSProvider(m.cfg.LetsEncrypt.DNSProvider, m.cfg.LetsEncrypt.DNSCredentials)
		if providerErr != nil {
			return nil, providerErr
		}
		dnsProvider = provider
	}

	accountKey, err := m.accountKey()
	if err != nil {
		return nil, err
	}
	client := &acme.Client{
		Key:          accountKey,
		DirectoryURL: m.DirectoryURL(),
		UserAgent:    acmeUserAgent,
	}
	if err := m.registerAccount(ctx, client); err != nil {
		return nil, err
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(host))
	if err != nil {
		return nil, fmt.Errorf("ssl: authorize order for %q: %w", host, err)
	}
	for _, authzURL := range order.AuthzURLs {
		if err := m.solve(ctx, client, authzURL, challengeType, dnsProvider); err != nil {
			return nil, err
		}
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, fmt.Errorf("ssl: wait for order on %q: %w", host, err)
	}

	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ssl: generate certificate key for %q: %w", host, err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: host},
		DNSNames: []string{host},
	}, certKey)
	if err != nil {
		return nil, fmt.Errorf("ssl: build csr for %q: %w", host, err)
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("ssl: finalize order for %q: %w", host, err)
	}
	var cert *Certificate
	if persist {
		if err := writeChain(LetsEncryptDir(m.locator.SSLRoot, host), chain, certKey); err != nil {
			return nil, err
		}
		cert, err = ParseCandidate(letsEncryptCandidate(m.locator.SSLRoot, host))
	} else {
		cert, err = certificateFromChain(host, chain, certKey)
	}
	if err != nil {
		return nil, err
	}
	if persist && host == m.fqdn {
		m.install(cert)
	}
	if persist && challengeType == ChallengeDNS01 && m.onDNSCredentialSuccess != nil {
		m.onDNSCredentialSuccess(time.Now().UTC())
	}
	return cert, nil
}

func certificateFromChain(host string, chain [][]byte, key *ecdsa.PrivateKey) (*Certificate, error) {
	if len(chain) == 0 {
		return nil, ErrEmptyChain
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("ssl: parse issued certificate for %q: %w", host, err)
	}
	tlsCertificate := tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}
	return &Certificate{
		FQDN: host, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		Leaf: leaf, TLS: tlsCertificate,
	}, nil
}

// registerAccount creates the ACME account on first use and treats an
// already-registered key as success.
func (m *Manager) registerAccount(ctx context.Context, client *acme.Client) error {
	account := &acme.Account{}
	if email := strings.TrimSpace(m.cfg.LetsEncrypt.Email); email != "" {
		account.Contact = []string{"mailto:" + email}
	}
	if _, err := client.Register(ctx, account, acme.AcceptTOS); err != nil {
		if errors.Is(err, acme.ErrAccountAlreadyExists) {
			return nil
		}
		return fmt.Errorf("ssl: register acme account: %w", err)
	}
	return nil
}

// solve satisfies one authorization using the configured challenge type.
func (m *Manager) solve(ctx context.Context, client *acme.Client, authzURL string, challengeType ChallengeType, dnsProvider challenge.Provider) error {
	authz, err := client.GetAuthorization(ctx, authzURL)
	if err != nil {
		return fmt.Errorf("ssl: fetch authorization: %w", err)
	}
	if authz.Status == acme.StatusValid {
		return nil
	}
	challenge := pickChallenge(authz.Challenges, challengeType)
	if challenge == nil {
		return fmt.Errorf("%w: %s for %q", ErrChallengeUnavailable, challengeType, authz.Identifier.Value)
	}
	cleanup, err := m.prepareChallenge(ctx, client, challengeType, challenge, authz.Identifier.Value, dnsProvider)
	if err != nil {
		return err
	}
	defer cleanup()

	if _, err := client.Accept(ctx, challenge); err != nil {
		return fmt.Errorf("ssl: accept %s challenge for %q: %w", challengeType, authz.Identifier.Value, err)
	}
	if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
		return fmt.Errorf("ssl: %s validation of %q failed: %w", challengeType, authz.Identifier.Value, err)
	}
	return nil
}

// pickChallenge returns the offered challenge matching want, or nil.
func pickChallenge(offered []*acme.Challenge, want ChallengeType) *acme.Challenge {
	for _, challenge := range offered {
		if challenge != nil && challenge.Type == string(want) {
			return challenge
		}
	}
	return nil
}

// prepareChallenge arms the local responder or DNS provider for one
// challenge and returns the function that removes the challenge response.
func (m *Manager) prepareChallenge(ctx context.Context, client *acme.Client, challengeType ChallengeType, challenge *acme.Challenge, identifier string, dnsProvider challenge.Provider) (func(), error) {
	switch challengeType {
	case ChallengeHTTP01:
		response, err := client.HTTP01ChallengeResponse(challenge.Token)
		if err != nil {
			return nil, fmt.Errorf("ssl: build http-01 response: %w", err)
		}
		path := client.HTTP01ChallengePath(challenge.Token)
		m.challengeMu.Lock()
		m.httpTokens[path] = response
		m.challengeMu.Unlock()
		return func() {
			m.challengeMu.Lock()
			delete(m.httpTokens, path)
			m.challengeMu.Unlock()
		}, nil

	case ChallengeTLSALPN01:
		cert, err := client.TLSALPN01ChallengeCert(challenge.Token, identifier)
		if err != nil {
			return nil, fmt.Errorf("ssl: build tls-alpn-01 certificate: %w", err)
		}
		name := normalizeHost(identifier)
		m.challengeMu.Lock()
		m.alpnCerts[name] = &cert
		m.challengeMu.Unlock()
		return func() {
			m.challengeMu.Lock()
			delete(m.alpnCerts, name)
			m.challengeMu.Unlock()
		}, nil

	case ChallengeDNS01:
		if dnsProvider == nil {
			return nil, fmt.Errorf("ssl: DNS-01 provider is required")
		}
		keyAuth, err := client.HTTP01ChallengeResponse(challenge.Token)
		if err != nil {
			return nil, fmt.Errorf("ssl: build dns-01 key authorization: %w", err)
		}
		domain := normalizeHost(identifier)
		if err := dnsProvider.Present(ctx, domain, challenge.Token, keyAuth); err != nil {
			return nil, fmt.Errorf("ssl: publish dns-01 challenge for %q: provider operation failed", domain)
		}
		return func() {
			_ = dnsProvider.CleanUp(ctx, domain, challenge.Token, keyAuth)
		}, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrInvalidChallenge, challengeType)
}

// accountKey loads the persisted ACME account key, generating and storing a
// new P-256 key on first use. Key material never appears in returned errors.
func (m *Manager) accountKey() (crypto.Signer, error) {
	path := m.AccountKeyPath()
	stored, err := os.ReadFile(path)
	switch {
	case err == nil:
		block, _ := pem.Decode(stored)
		if block == nil || block.Type != ecPrivateKeyPEMType {
			return nil, fmt.Errorf("%w: %s", ErrBadAccountKey, path)
		}
		key, parseErr := x509.ParseECPrivateKey(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: %s", ErrBadAccountKey, path)
		}
		return key, nil
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, fmt.Errorf("ssl: read acme account key %s: %w", path, err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ssl: generate acme account key: %w", err)
	}
	if err := writePrivateKey(path, key, privatePerm); err != nil {
		return nil, err
	}
	return key, nil
}

// writePrivateKey PEM-encodes an EC key and writes it with owner-only
// permissions, creating its parent directory with dirPerm.
func writePrivateKey(path string, key *ecdsa.PrivateKey, dirPerm os.FileMode) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("ssl: encode private key: %w", err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: ecPrivateKeyPEMType, Bytes: der})
	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return fmt.Errorf("ssl: create %s: %w", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, encoded, keyFilePerm); err != nil {
		return fmt.Errorf("ssl: write %s: %w", path, err)
	}
	if err := os.Chmod(path, keyFilePerm); err != nil {
		return fmt.Errorf("ssl: set permissions on %s: %w", path, err)
	}
	return nil
}

// writeChain writes an issued chain and its key into dir using the certbot
// filenames: fullchain.pem at 0644 and privkey.pem at 0600.
func writeChain(dir string, chain [][]byte, key *ecdsa.PrivateKey) error {
	if len(chain) == 0 {
		return ErrEmptyChain
	}
	var fullchain bytes.Buffer
	for _, der := range chain {
		if err := pem.Encode(&fullchain, &pem.Block{Type: certificatePEMType, Bytes: der}); err != nil {
			return fmt.Errorf("ssl: encode certificate chain: %w", err)
		}
	}
	if err := os.MkdirAll(dir, certDirPerm); err != nil {
		return fmt.Errorf("ssl: create %s: %w", dir, err)
	}
	certPath := filepath.Join(dir, FullChainFile)
	if err := os.WriteFile(certPath, fullchain.Bytes(), certFilePerm); err != nil {
		return fmt.Errorf("ssl: write %s: %w", certPath, err)
	}
	if err := os.Chmod(certPath, certFilePerm); err != nil {
		return fmt.Errorf("ssl: set permissions on %s: %w", certPath, err)
	}
	return writePrivateKey(filepath.Join(dir, PrivKeyFile), key, certDirPerm)
}
