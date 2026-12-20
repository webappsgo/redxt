package service

import (
	"context"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/ssl"
)

// AddUserDomain claims a domain for the authenticated user's personal namespace.
func (s *Service) AddUserDomain(ctx context.Context, userID int64, in AddDomainInput) (model.Domain, error) {
	org, err := s.store.PersonalOrg(ctx, userID)
	if err != nil {
		return model.Domain{}, mapStoreErr(err)
	}
	return s.AddDomain(ctx, org.ID, userID, in)
}

// ListUserDomains returns only domains whose canonical owner is userID.
func (s *Service) ListUserDomains(ctx context.Context, userID int64) ([]model.Domain, error) {
	domains, err := s.store.ListDomainsByOwner(ctx, "user", userID)
	return domains, mapStoreErr(err)
}

// ListUserDomainsPage returns a bounded page of the authenticated user's domains.
func (s *Service) ListUserDomainsPage(ctx context.Context, userID int64, limit, offset int) ([]model.Domain, int, error) {
	domains, total, err := s.store.ListDomainsByOwnerPage(ctx, "user", userID, limit, offset)
	return domains, total, mapStoreErr(err)
}

// UserDomain resolves a domain name inside one user's ownership scope.
func (s *Service) UserDomain(ctx context.Context, userID int64, name string) (model.Domain, error) {
	domain, err := s.store.DomainByOwnerName(ctx, "user", userID, name)
	return domain, mapStoreErr(err)
}

// RemoveUserDomain releases a claim without exposing another owner's name.
func (s *Service) RemoveUserDomain(ctx context.Context, userID int64, name string) error {
	domain, err := s.UserDomain(ctx, userID, name)
	if err != nil {
		return err
	}
	s.domainAudit(ctx, domain.ID, store.EventDomainRemoved, userID, nil)
	if err = s.store.DeleteDomain(ctx, domain.ID); err != nil {
		return mapStoreErr(err)
	}
	s.invalidateDomainResolutionCache(domain.Name)
	if s.certs != nil {
		s.certs.RemoveDomainCertificate(domain.Name)
	}
	s.audit(ctx, domain.OrgID, store.EventDomainRemoved, model.ActorUser, userID, 0,
		map[string]any{"domain": domain.Name})
	return nil
}

// UserVerificationInstructions returns the ownership challenge for one of
// the caller's domains, reissuing an expired pending token when needed.
func (s *Service) UserVerificationInstructions(ctx context.Context, userID int64, name string) (VerificationRecord, error) {
	domain, err := s.UserDomain(ctx, userID, name)
	if err != nil {
		return VerificationRecord{}, err
	}
	return s.verificationInstructions(ctx, domain, userID)
}

// VerifyUserDomain checks the TXT proof for one domain owned by userID.
func (s *Service) VerifyUserDomain(ctx context.Context, userID int64, name string) (model.Domain, error) {
	domain, err := s.UserDomain(ctx, userID, name)
	if err != nil {
		return model.Domain{}, err
	}
	return s.verifyDomain(ctx, domain, userID)
}

// RenewUserDomainSSL forces renewal only for a domain owned by userID.
func (s *Service) RenewUserDomainSSL(ctx context.Context, userID int64, name string) (model.Domain, error) {
	domain, err := s.UserDomain(ctx, userID, name)
	if err != nil {
		return model.Domain{}, err
	}
	if !domain.Verified() || !domain.SSLEnabled {
		return model.Domain{}, ErrForbidden
	}
	challengeType := ssl.ChallengeType(domain.SSLChallenge)
	if challengeType == "" {
		if s.certs == nil {
			return model.Domain{}, ErrDisabled
		}
		challengeType = s.certs.Challenge()
	}
	if err = s.issueDomainCertificate(ctx, domain, challengeType, nil, model.ActorUser, userID); err != nil {
		return model.Domain{}, err
	}
	result, err := s.store.DomainByID(ctx, domain.ID)
	return result, mapStoreErr(err)
}
