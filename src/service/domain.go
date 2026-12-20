package service

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/ssl"
	"github.com/webappsgo/redxt/src/user"
)

// VerificationPrefix is the label the ownership TXT record is published
// under. Ownership is proved by a record only the domain's operator can
// publish; the CNAME or address record that later routes traffic is not
// proof, because anyone may point a name at this server.
const VerificationPrefix = "_verify."

// Verification failure codes reported to the caller.
const (
	// CodeTXTRecordMissing means the lookup succeeded but no published
	// value matched the expected token.
	CodeTXTRecordMissing = "TXT_RECORD_MISSING"
	// CodeDNSLookupFailed means the lookup itself did not complete, which
	// is a different problem from a wrong value and is retryable.
	CodeDNSLookupFailed = "DNS_LOOKUP_FAILED"
	// CodeVerificationExpired means the pending challenge reached its TTL.
	CodeVerificationExpired = "VERIFICATION_TOKEN_EXPIRED"
)

// VerificationError reports why a domain failed to verify.
type VerificationError struct {
	Code   string
	Domain string
	Detail string
}

// Error renders the failure for logs and API details.
func (e *VerificationError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Domain)
	}
	return fmt.Sprintf("%s: %s: %s", e.Code, e.Domain, e.Detail)
}

// Is lets a caller classify a verification failure with errors.Is while
// still reading the specific code off the value.
func (e *VerificationError) Is(target error) bool {
	return target == ErrValidation
}

// Resolver is the DNS lookup the verification flow needs. It is an
// interface so a test can supply published values without a network.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// SetResolver replaces the resolver used for ownership verification.
func (s *Service) SetResolver(r Resolver) {
	if r != nil {
		s.resolver = r
	}
}

// SetCertManager supplies the ACME manager used to issue certificates
// for verified custom domains. Issuance goes through the existing
// manager rather than a second TLS path, so every certificate this
// server holds is stored, renewed, and served the same way.
func (s *Service) SetCertManager(m *ssl.Manager) {
	s.certs = m
}

// LoadDomainCertificates installs stored certificates before the HTTPS
// listener starts accepting custom-domain SNI handshakes.
func (s *Service) LoadDomainCertificates(ctx context.Context) error {
	if s.certs == nil {
		return nil
	}
	domains, err := s.store.ListServableDomains(ctx)
	if err != nil {
		return mapStoreErr(err)
	}
	for _, domain := range domains {
		if !domain.SSLEnabled || domain.SSLStatus != model.SSLIssued || domain.SSLCertPEM == "" || domain.SSLKeyPEM == "" {
			continue
		}
		if s.cipher == nil {
			return errors.New("service: encryption key unavailable for custom-domain certificates")
		}
		certPEM, certErr := s.cipher.DecryptString(domain.SSLCertPEM)
		if certErr != nil {
			return fmt.Errorf("service: decrypt certificate for %q: %w", domain.Name, certErr)
		}
		keyPEM, keyErr := s.cipher.DecryptString(domain.SSLKeyPEM)
		if keyErr != nil {
			return fmt.Errorf("service: decrypt private key for %q: %w", domain.Name, keyErr)
		}
		pair, pairErr := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if pairErr != nil {
			return fmt.Errorf("service: parse stored certificate for %q: %w", domain.Name, pairErr)
		}
		if setErr := s.certs.SetDomainCertificate(domain.Name, pair); setErr != nil {
			return fmt.Errorf("service: install stored certificate for %q: %w", domain.Name, setErr)
		}
	}
	return nil
}

// domains returns the custom-domain configuration block.
func (s *Service) domainConfig() *domainPolicy {
	cfg := s.domains()
	return &domainPolicy{
		maxPerUser:      cfg.MaxDomainsPerUser,
		maxPerOrg:       cfg.MaxDomainsPerOrg,
		requireSSL:      cfg.RequireSSL,
		allowApex:       cfg.AllowApex,
		allowSubdomain:  cfg.AllowSubdomain,
		allowWildcard:   cfg.AllowWildcard,
		verificationTTL: cfg.VerificationTTL.Duration(),
		reserved:        cfg.Reserved,
		blockedPatterns: cfg.BlockedPatterns,
	}
}

// domainPolicy is the resolved custom-domain policy for one request,
// pulled out of config once so each check below reads plainly.
type domainPolicy struct {
	maxPerUser      int
	maxPerOrg       int
	requireSSL      bool
	allowApex       bool
	allowSubdomain  bool
	allowWildcard   bool
	verificationTTL time.Duration
	reserved        []string
	blockedPatterns []string
}

// AddDomainInput is one custom domain being claimed.
type AddDomainInput struct {
	Domain  string
	Purpose string
}

// DomainSSLInput configures ACME issuance for one verified custom domain.
type DomainSSLInput struct {
	Challenge   string
	Provider    string
	Credentials map[string]string
}

// AddDomain records a custom domain for an organization in the pending,
// unverified state.
//
// Nothing is served for the domain until ownership is proved: the row is
// created so the verification token has somewhere to live, not so the
// domain becomes usable.
func (s *Service) AddDomain(ctx context.Context, orgID, actorID int64, in AddDomainInput) (model.Domain, error) {
	policy := s.domainConfig()
	access, err := s.require(ctx, orgID, actorID, user.PermOrgSettings)
	if err != nil {
		return model.Domain{}, err
	}

	name, wildcard, err := s.normalizeClaim(in.Domain, policy)
	if err != nil {
		return model.Domain{}, err
	}

	purpose := strings.TrimSpace(in.Purpose)
	if purpose == "" {
		purpose = model.PurposeUI
	}
	if !model.ValidPurpose(purpose) {
		return model.Domain{}, validationError("unknown custom domain purpose")
	}

	token, err := security.RandomString(security.RandomLength)
	if err != nil {
		return model.Domain{}, err
	}

	now := s.now().UTC()
	ownerType, ownerID := "org", orgID
	if access.Org.Personal {
		ownerType, ownerID = "user", actorID
	}
	domain, err := s.store.CreateDomainWithLimits(ctx, model.Domain{
		OwnerType:             ownerType,
		OwnerID:               ownerID,
		OrgID:                 orgID,
		Name:                  name,
		Purpose:               purpose,
		IsApex:                user.IsApexDomain(name),
		IsWildcard:            wildcard,
		VerificationToken:     token,
		VerificationExpiresAt: now.Add(policy.verificationTTL),
		SSLEnabled:            policy.requireSSL,
	}, policy.maxPerOrg, policy.maxPerUser, access.Org.Personal)
	if err != nil {
		return model.Domain{}, mapStoreErr(err)
	}

	s.domainAudit(ctx, domain.ID, store.EventDomainAdded, actorID,
		map[string]any{"domain": name, "purpose": purpose})
	s.audit(ctx, orgID, store.EventDomainAdded, model.ActorUser, actorID, 0,
		map[string]any{"domain": name})

	return domain, nil
}

// normalizeClaim validates a requested domain against the operator's
// policy and returns the canonical name plus whether it is a wildcard.
func (s *Service) normalizeClaim(raw string, policy *domainPolicy) (string, bool, error) {
	candidate := strings.ToLower(strings.TrimSpace(raw))
	candidate = strings.TrimSuffix(candidate, ".")

	wildcard := user.IsWildcardDomain(candidate)
	if wildcard && !policy.allowWildcard {
		return "", false, validationError("wildcard domains are not accepted")
	}

	name, err := user.ValidateDomain(candidate)
	if err != nil {
		return "", false, validationError(err.Error())
	}

	apex := user.IsApexDomain(name)
	if apex && !policy.allowApex {
		return "", false, validationError("apex domains are not accepted")
	}
	if !apex && !wildcard && !policy.allowSubdomain {
		return "", false, validationError("subdomains are not accepted")
	}

	// A reserved name is one the operator serves themselves. Letting a
	// tenant claim it would let them intercept this server's own traffic.
	bare := strings.TrimPrefix(name, "*.")
	for _, reserved := range policy.reserved {
		reserved = strings.ToLower(strings.TrimSpace(reserved))
		if reserved == "" {
			continue
		}
		if bare == reserved || strings.HasSuffix(bare, "."+reserved) {
			return "", false, validationError("that domain is reserved")
		}
	}

	for _, pattern := range policy.blockedPatterns {
		re, compileErr := regexp.Compile(pattern)
		if compileErr != nil {
			continue
		}
		if re.MatchString(bare) {
			return "", false, validationError("that domain is not accepted")
		}
	}

	return name, wildcard, nil
}

// VerificationRecord describes the TXT record an operator must publish.
type VerificationRecord struct {
	Name  string
	Type  string
	Value string
}

// VerificationInstructions returns what to publish to prove ownership of
// a domain the caller's organization has claimed.
func (s *Service) VerificationInstructions(ctx context.Context, orgID, actorID, domainID int64) (VerificationRecord, error) {
	domain, err := s.domainForOrg(ctx, orgID, actorID, domainID, user.PermOrgSettings)
	if err != nil {
		return VerificationRecord{}, err
	}
	return s.verificationInstructions(ctx, domain, actorID)
}

func (s *Service) verificationInstructions(ctx context.Context, domain model.Domain, actorID int64) (VerificationRecord, error) {
	now := s.now().UTC()
	var err error
	if !domain.Verified() && (domain.VerificationExpiresAt.IsZero() || !now.Before(domain.VerificationExpiresAt)) {
		token, tokenErr := security.RandomString(security.RandomLength)
		if tokenErr != nil {
			return VerificationRecord{}, tokenErr
		}
		policy := s.domainConfig()
		domain, err = s.store.RenewDomainVerification(ctx, domain.ID, token, now.Add(policy.verificationTTL), now)
		if err != nil {
			return VerificationRecord{}, mapStoreErr(err)
		}
		s.domainAudit(ctx, domain.ID, store.EventDomainVerificationTokenReissued, actorID, nil)
	}
	return VerificationRecord{
		Name:  VerificationPrefix + strings.TrimPrefix(domain.Name, "*."),
		Type:  "TXT",
		Value: domain.VerificationToken,
	}, nil
}

// VerifyDomain checks the ownership TXT record and, on success, puts the
// domain into service.
//
// Verification is never skipped and never assumed: activation happens
// only after a published record matches the token this server issued.
func (s *Service) VerifyDomain(ctx context.Context, orgID, actorID, domainID int64) (model.Domain, error) {
	domain, err := s.domainForOrg(ctx, orgID, actorID, domainID, user.PermOrgSettings)
	if err != nil {
		return model.Domain{}, err
	}
	return s.verifyDomain(ctx, domain, actorID)
}

func (s *Service) verifyDomain(ctx context.Context, domain model.Domain, actorID int64) (model.Domain, error) {
	var err error
	if domain.Verified() {
		return domain, nil
	}
	if domain.VerificationExpiresAt.IsZero() || !s.now().UTC().Before(domain.VerificationExpiresAt) {
		return model.Domain{}, &VerificationError{
			Code: CodeVerificationExpired, Domain: domain.Name,
			Detail: "request new DNS instructions before verifying",
		}
	}

	if err = s.checkOwnership(ctx, domain); err != nil {
		if recordErr := s.store.RecordVerificationAttempt(ctx, domain.ID,
			model.VerificationFailed); recordErr != nil {
			return model.Domain{}, mapStoreErr(recordErr)
		}
		s.domainAudit(ctx, domain.ID, store.EventDomainFailed, actorID,
			map[string]any{"error": err.Error()})
		return model.Domain{}, err
	}

	if err = s.store.RecordVerificationAttempt(ctx, domain.ID,
		model.VerificationVerified); err != nil {
		return model.Domain{}, mapStoreErr(err)
	}
	if err = s.store.ActivateDomain(ctx, domain.ID); err != nil {
		return model.Domain{}, mapStoreErr(err)
	}
	s.invalidateDomainResolutionCache(domain.Name)

	s.domainAudit(ctx, domain.ID, store.EventDomainVerified, actorID, nil)
	s.audit(ctx, domain.OrgID, store.EventDomainActivated, model.ActorUser, actorID, 0,
		map[string]any{"domain": domain.Name})

	verified, err := s.store.DomainByID(ctx, domain.ID)
	if err != nil {
		return model.Domain{}, mapStoreErr(err)
	}

	// Certificate issuance is best-effort at this point: the domain is
	// proven and may be served over plain HTTP while the ACME order
	// completes, and a transient CA failure must not undo a verification
	// the operator has already satisfied. The failure is recorded on the
	// row so the scheduled renewal pass retries it.
	if verified.SSLEnabled {
		if issueErr := s.issueCertificate(ctx, verified); issueErr != nil {
			s.domainAudit(ctx, verified.ID, store.EventDomainSSLFailure, actorID,
				map[string]any{"error": issueErr.Error()})
		}
		return s.reloadDomain(ctx, verified.ID)
	}

	return verified, nil
}

// RetryPendingDomainVerifications rechecks expired or failed TXT lookups in
// bounded batches. Expected DNS mismatches do not fail the scheduler task.
func (s *Service) RetryPendingDomainVerifications(ctx context.Context) (int, error) {
	domains, err := s.store.ListPendingVerification(ctx, 500)
	if err != nil {
		return 0, mapStoreErr(err)
	}
	verified := 0
	for _, domain := range domains {
		if err = ctx.Err(); err != nil {
			return verified, err
		}
		if _, err = s.verifyDomain(ctx, domain, 0); err != nil {
			if errors.Is(err, ErrValidation) {
				continue
			}
			return verified, err
		}
		verified++
	}
	return verified, nil
}

// CleanupExpiredDomains removes unverified claims after their published
// challenge expires, retaining a domain-name audit snapshot first.
func (s *Service) CleanupExpiredDomains(ctx context.Context) (int, error) {
	domains, err := s.store.ListExpiredUnverifiedDomains(ctx, s.now(), 500)
	if err != nil {
		return 0, mapStoreErr(err)
	}
	removed := 0
	for _, domain := range domains {
		if err = ctx.Err(); err != nil {
			return removed, err
		}
		s.domainAudit(ctx, domain.ID, store.EventDomainDeleted, 0, map[string]any{"reason": "verification_expired"})
		if err = s.store.DeleteDomain(ctx, domain.ID); err != nil {
			return removed, mapStoreErr(err)
		}
		s.invalidateDomainResolutionCache(domain.Name)
		if s.certs != nil {
			s.certs.RemoveDomainCertificate(domain.Name)
		}
		removed++
	}
	return removed, nil
}

// checkOwnership performs the TXT comparison.
func (s *Service) checkOwnership(ctx context.Context, domain model.Domain) error {
	name := VerificationPrefix + strings.TrimPrefix(domain.Name, "*.")

	values, err := s.resolver.LookupTXT(ctx, name)
	if err != nil {
		var dnsErr *net.DNSError
		// A name that does not exist yet is the ordinary case of an
		// operator who has not published the record, so it is reported as
		// a missing record rather than as a lookup failure the caller
		// cannot act on.
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return &VerificationError{Code: CodeTXTRecordMissing, Domain: name}
		}
		return &VerificationError{
			Code: CodeDNSLookupFailed, Domain: name, Detail: err.Error(),
		}
	}

	want := []byte(domain.VerificationToken)
	match := 0
	for _, value := range values {
		got := []byte(strings.TrimSpace(value))
		if len(got) != len(want) {
			continue
		}
		match |= subtle.ConstantTimeCompare(got, want)
	}
	if match != 1 {
		return &VerificationError{Code: CodeTXTRecordMissing, Domain: name}
	}
	return nil
}

// issueCertificate obtains a certificate through the server's existing
// ACME manager and records the outcome on the domain row.
func (s *Service) issueCertificate(ctx context.Context, domain model.Domain) error {
	if s.certs == nil {
		return errors.New("service: no certificate manager configured")
	}
	// A certificate is only ever requested for a proven domain. Asking a
	// CA to validate a name this server has no claim to would be an
	// abuse of the ACME account as well as a way to probe other people's
	// DNS.
	if !domain.Verified() {
		return ErrForbidden
	}

	challengeType := ssl.ChallengeType(domain.SSLChallenge)
	if challengeType == "" {
		challengeType = s.certs.Challenge()
	}
	return s.issueDomainCertificate(ctx, domain, challengeType, nil, model.ActorSystem, 0)
}

// ConfigureUserDomainSSL validates and stores per-domain DNS credentials,
// then obtains and installs a certificate for a verified user-owned domain.
func (s *Service) ConfigureUserDomainSSL(ctx context.Context, userID int64, name string, in DomainSSLInput) (model.Domain, error) {
	domain, err := s.UserDomain(ctx, userID, name)
	if err != nil {
		return model.Domain{}, err
	}
	return s.configureDomainSSL(ctx, domain, in, userID)
}

func (s *Service) configureDomainSSL(ctx context.Context, domain model.Domain, in DomainSSLInput, actorID int64) (model.Domain, error) {
	if s.certs == nil || !s.certs.ACMEEnabled() {
		return model.Domain{}, ErrDisabled
	}
	if !domain.Verified() || domain.Status != model.DomainActive {
		return model.Domain{}, ErrForbidden
	}
	challengeType := ssl.ChallengeType(strings.ToLower(strings.TrimSpace(in.Challenge)))
	if challengeType == "" || challengeType == "auto" {
		switch {
		case strings.TrimSpace(in.Provider) != "":
			challengeType = ssl.ChallengeDNS01
		case domain.IsWildcard:
			challengeType = ssl.ChallengeDNS01
		default:
			challengeType = ssl.ChallengeTLSALPN01
		}
	}
	if domain.IsWildcard && challengeType != ssl.ChallengeDNS01 {
		return model.Domain{}, fmt.Errorf("%w: wildcard domains require dns-01", ErrValidation)
	}
	updated := domain
	updated.SSLChallenge = challengeType.String()
	updated.SSLStatus = model.SSLPending
	updated.SSLLastError = ""
	var err error
	var provider challenge.Provider
	if challengeType == ssl.ChallengeDNS01 {
		if strings.TrimSpace(in.Provider) == "" || len(in.Credentials) == 0 {
			return model.Domain{}, fmt.Errorf("%w: DNS-01 requires a provider and credentials", ErrValidation)
		}
		provider, err = newDomainDNSProvider(in.Provider, in.Credentials)
		if err != nil {
			return model.Domain{}, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		if s.cipher == nil {
			return model.Domain{}, errors.New("service: encryption key unavailable")
		}
		encoded, marshalErr := json.Marshal(in.Credentials)
		if marshalErr != nil {
			return model.Domain{}, fmt.Errorf("service: encode DNS credentials: %w", marshalErr)
		}
		updated.SSLProvider = strings.ToLower(strings.TrimSpace(in.Provider))
		updated.SSLCredentials, err = s.cipher.EncryptString(string(encoded))
		if err != nil {
			return model.Domain{}, fmt.Errorf("service: encrypt DNS credentials: %w", err)
		}
	} else if challengeType != ssl.ChallengeHTTP01 && challengeType != ssl.ChallengeTLSALPN01 {
		return model.Domain{}, fmt.Errorf("%w: unsupported SSL challenge", ErrValidation)
	} else if strings.TrimSpace(in.Provider) != "" || len(in.Credentials) != 0 {
		return model.Domain{}, fmt.Errorf("%w: DNS credentials require dns-01", ErrValidation)
	}
	if err = s.store.SetDomainSSL(ctx, updated); err != nil {
		return model.Domain{}, mapStoreErr(err)
	}
	s.invalidateDomainResolutionCache(domain.Name)
	if err = s.issueDomainCertificate(ctx, updated, challengeType, provider, model.ActorUser, actorID); err != nil {
		return model.Domain{}, err
	}
	result, err := s.store.DomainByID(ctx, domain.ID)
	return result, mapStoreErr(err)
}

func newDomainDNSProvider(name string, credentials map[string]string) (challenge.Provider, error) {
	return ssl.NewDNSProvider(name, credentials)
}

func (s *Service) issueDomainCertificate(ctx context.Context, domain model.Domain, challengeType ssl.ChallengeType, provider challenge.Provider, actorType string, actorID int64) error {
	updated := domain
	updated.SSLChallenge = challengeType.String()
	var challengeProvider = provider
	if challengeType == ssl.ChallengeDNS01 && challengeProvider == nil {
		if s.cipher == nil {
			return errors.New("service: encryption key unavailable")
		}
		cleartext, err := s.cipher.DecryptString(domain.SSLCredentials)
		if err != nil {
			return fmt.Errorf("service: decrypt DNS credentials: %w", err)
		}
		var credentials map[string]string
		if err = json.Unmarshal([]byte(cleartext), &credentials); err != nil {
			return fmt.Errorf("service: decode DNS credentials: %w", err)
		}
		challengeProvider, err = newDomainDNSProvider(domain.SSLProvider, credentials)
		if err != nil {
			return fmt.Errorf("service: restore DNS provider: %w", err)
		}
	}
	cert, err := s.certs.IssueForWithChallenge(ctx, domain.Name, challengeType, challengeProvider)
	if err != nil {
		safeErr := s.safeDomainSSLError(domain, err)
		updated.SSLStatus = model.SSLFailed
		updated.SSLLastError = safeErr.Error()
		if saveErr := s.store.SetDomainSSL(ctx, updated); saveErr != nil {
			return mapStoreErr(saveErr)
		}
		s.invalidateDomainResolutionCache(domain.Name)
		return safeErr
	}
	if s.cipher == nil {
		return errors.New("service: encryption key unavailable")
	}
	var chain pemBuffer
	for _, der := range cert.TLS.Certificate {
		if err = chain.add("CERTIFICATE", der); err != nil {
			return err
		}
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.TLS.PrivateKey)
	if err != nil {
		return fmt.Errorf("service: encode certificate private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	updated.SSLCertPEM, err = s.cipher.EncryptString(chain.String())
	if err != nil {
		return fmt.Errorf("service: encrypt certificate: %w", err)
	}
	updated.SSLKeyPEM, err = s.cipher.EncryptString(string(keyPEM))
	if err != nil {
		return fmt.Errorf("service: encrypt certificate key: %w", err)
	}
	updated.SSLStatus = model.SSLIssued
	updated.SSLEnabled = true
	updated.SSLLastError = ""
	updated.SSLIssuedAt = cert.NotBefore
	updated.SSLExpiresAt = cert.NotAfter
	if err = s.store.SetDomainSSL(ctx, updated); err != nil {
		return mapStoreErr(err)
	}
	s.invalidateDomainResolutionCache(domain.Name)
	if err = s.certs.SetDomainCertificate(domain.Name, cert.TLS); err != nil {
		return err
	}
	s.domainAuditAs(ctx, domain.ID, store.EventDomainSSLIssued, actorType, actorID,
		map[string]any{"expires_at": cert.NotAfter.UTC().Format(time.RFC3339)})
	return nil
}

func (s *Service) safeDomainSSLError(domain model.Domain, cause error) error {
	message := cause.Error()
	if domain.SSLCredentials != "" {
		if s.cipher == nil {
			return errors.New("service: custom-domain certificate issuance failed")
		}
		encoded, err := s.cipher.DecryptString(domain.SSLCredentials)
		if err != nil {
			return errors.New("service: custom-domain certificate issuance failed")
		}
		var credentials map[string]string
		if err = json.Unmarshal([]byte(encoded), &credentials); err != nil {
			return errors.New("service: custom-domain certificate issuance failed")
		}
		for _, secret := range credentials {
			if secret != "" {
				message = strings.ReplaceAll(message, secret, "[redacted]")
			}
		}
	}
	return fmt.Errorf("service: custom-domain certificate issuance failed: %s", message)
}

type pemBuffer struct{ bytes []byte }

func (b *pemBuffer) add(kind string, der []byte) error {
	block := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	if len(block) == 0 {
		return errors.New("service: encode certificate chain")
	}
	b.bytes = append(b.bytes, block...)
	return nil
}

func (b pemBuffer) String() string { return string(b.bytes) }

// RenewCertificates reissues certificates that are inside the renewal
// window. It is what the scheduler calls; it takes no caller identity
// because it acts for the server itself.
func (s *Service) RenewCertificates(ctx context.Context) (int, error) {
	if s.certs == nil {
		return 0, nil
	}

	cutoff := s.now().Add(30 * 24 * time.Hour)

	due, err := s.store.ListRenewals(ctx, cutoff)
	if err != nil {
		return 0, mapStoreErr(err)
	}

	renewed := 0
	for _, domain := range due {
		if issueErr := s.issueCertificate(ctx, domain); issueErr != nil {
			s.domainAudit(ctx, domain.ID, store.EventDomainSSLFailure, 0,
				map[string]any{"error": issueErr.Error()})
			continue
		}
		renewed++
	}
	return renewed, nil
}

// ListDomains returns an organization's custom domains.
func (s *Service) ListDomains(ctx context.Context, orgID, actorID int64) ([]model.Domain, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return nil, err
	}
	domains, err := s.store.ListOrgDomains(ctx, orgID)
	return domains, mapStoreErr(err)
}

// SetDomainPurpose changes which surface a verified domain serves.
func (s *Service) SetDomainPurpose(ctx context.Context, orgID, actorID, domainID int64, purpose string) error {
	if !model.ValidPurpose(purpose) {
		return validationError("unknown custom domain purpose")
	}
	domain, err := s.domainForOrg(ctx, orgID, actorID, domainID, user.PermOrgSettings)
	if err != nil {
		return err
	}
	if err = s.store.UpdateDomainPurpose(ctx, domain.ID, purpose); err != nil {
		return mapStoreErr(err)
	}
	s.invalidateDomainResolutionCache(domain.Name)

	s.domainAudit(ctx, domain.ID, store.EventDomainAdded, actorID,
		map[string]any{"purpose": purpose})
	return nil
}

// RemoveDomain releases a custom domain.
func (s *Service) RemoveDomain(ctx context.Context, orgID, actorID, domainID int64) error {
	domain, err := s.domainForOrg(ctx, orgID, actorID, domainID, user.PermOrgSettings)
	if err != nil {
		return err
	}
	s.domainAudit(ctx, domain.ID, store.EventDomainRemoved, actorID, nil)
	if err = s.store.DeleteDomain(ctx, domain.ID); err != nil {
		return mapStoreErr(err)
	}
	s.invalidateDomainResolutionCache(domain.Name)
	if s.certs != nil {
		s.certs.RemoveDomainCertificate(domain.Name)
	}

	s.audit(ctx, orgID, store.EventDomainRemoved, model.ActorUser, actorID, 0,
		map[string]any{"domain": domain.Name})
	return nil
}

// SuspendDomain takes a domain out of service without releasing it.
func (s *Service) SuspendDomain(ctx context.Context, orgID, actorID, domainID int64, reason string) error {
	domain, err := s.domainForOrg(ctx, orgID, actorID, domainID, user.PermOrgSettings)
	if err != nil {
		return err
	}
	if err = s.store.SuspendDomain(ctx, domain.ID, reason); err != nil {
		return mapStoreErr(err)
	}
	s.invalidateDomainResolutionCache(domain.Name)

	s.domainAudit(ctx, domain.ID, store.EventDomainSuspended, actorID,
		map[string]any{"reason": reason})
	return nil
}

// ResolveServableDomain maps an incoming Host header to the domain that
// should answer it.
//
// Only an active, verified domain resolves. A pending or suspended
// record answers as unknown, which is what keeps an unverified claim
// from taking over a hostname.
func (s *Service) ResolveServableDomain(ctx context.Context, host string) (model.Domain, error) {
	name := canonicalDomainHost(host)
	if h, _, err := net.SplitHostPort(name); err == nil {
		name = h
	}
	if name == "" {
		return model.Domain{}, ErrNotFound
	}
	if domain, ok := s.cachedDomain(name, s.now()); ok {
		return domain, nil
	}

	domain, err := s.store.DomainByName(ctx, name)
	if err == nil && domain.Servable() {
		s.cacheDomain(name, domain, s.now())
		return domain, nil
	}
	if err != nil && !errors.Is(mapStoreErr(err), ErrNotFound) {
		return model.Domain{}, mapStoreErr(err)
	}
	labels := strings.Split(name, ".")
	if len(labels) > 1 {
		wildcard := "*." + strings.Join(labels[1:], ".")
		domain, err = s.store.DomainByName(ctx, wildcard)
		if err == nil && domain.IsWildcard && domain.Servable() {
			s.cacheDomain(name, domain, s.now())
			return domain, nil
		}
		if err != nil && !errors.Is(mapStoreErr(err), ErrNotFound) {
			return model.Domain{}, mapStoreErr(err)
		}
	}
	return model.Domain{}, ErrNotFound
}

// ResolveDomainRequest returns a claimed custom domain for host, including
// pending and suspended claims so the HTTP layer can show their status page.
func (s *Service) ResolveDomainRequest(ctx context.Context, host string) (model.Domain, error) {
	if domain, err := s.ResolveServableDomain(ctx, host); err == nil {
		return domain, nil
	} else if !errors.Is(err, ErrNotFound) {
		return model.Domain{}, err
	}

	name := canonicalDomainHost(host)
	if h, _, err := net.SplitHostPort(name); err == nil {
		name = h
	}
	if name == "" {
		return model.Domain{}, ErrNotFound
	}
	domain, err := s.store.DomainByName(ctx, name)
	if err == nil {
		return domain, nil
	}
	if !errors.Is(mapStoreErr(err), ErrNotFound) {
		return model.Domain{}, mapStoreErr(err)
	}
	labels := strings.Split(name, ".")
	if len(labels) > 1 {
		wildcard := "*." + strings.Join(labels[1:], ".")
		domain, err = s.store.DomainByName(ctx, wildcard)
		if err == nil && domain.IsWildcard {
			return domain, nil
		}
		if err != nil && !errors.Is(mapStoreErr(err), ErrNotFound) {
			return model.Domain{}, mapStoreErr(err)
		}
	}
	return model.Domain{}, ErrNotFound
}

func canonicalDomainHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// domainForOrg loads a domain and confirms it belongs to the caller's
// organization.
//
// The ownership test is on the loaded row rather than in the query, and
// a mismatch is reported as not found, so a caller cannot learn that a
// domain id exists in some other organization.
func (s *Service) domainForOrg(ctx context.Context, orgID, actorID, domainID int64, perm user.Permission) (model.Domain, error) {
	if _, err := s.require(ctx, orgID, actorID, perm); err != nil {
		return model.Domain{}, err
	}

	domain, err := s.store.DomainByID(ctx, domainID)
	if err != nil {
		return model.Domain{}, mapStoreErr(err)
	}
	if domain.OwnerType != "org" || domain.OwnerID != orgID || domain.OrgID != orgID {
		return model.Domain{}, ErrNotFound
	}
	return domain, nil
}

// reloadDomain re-reads a row after a write so the caller sees the
// stored state rather than a locally assembled copy of it.
func (s *Service) reloadDomain(ctx context.Context, id int64) (model.Domain, error) {
	domain, err := s.store.DomainByID(ctx, id)
	return domain, mapStoreErr(err)
}

// domainAudit records a custom-domain event. As with the organization
// trail, a logging failure does not undo the action it describes.
func (s *Service) domainAudit(ctx context.Context, domainID int64, event string, actorID int64, details map[string]any) {
	actorType := model.ActorUser
	if actorID == 0 {
		actorType = model.ActorSystem
	}
	s.domainAuditAs(ctx, domainID, event, actorType, actorID, details)
}

func (s *Service) domainAuditAs(ctx context.Context, domainID int64, event, actorType string, actorID int64, details map[string]any) {
	_ = s.store.RecordDomainAudit(ctx, model.AuditEntry{
		SubjectID: domainID,
		Event:     event,
		ActorType: actorType,
		ActorID:   actorID,
		Details:   encodeDetails(details),
	})
}
