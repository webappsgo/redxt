package service

import (
	"context"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/ssl"
	"github.com/webappsgo/redxt/src/user"
)

// ListOrgDomainsPage returns a bounded page after checking organization permissions.
func (s *Service) ListOrgDomainsPage(ctx context.Context, orgID, actorID int64, limit, offset int) ([]model.Domain, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return nil, 0, err
	}
	domains, total, err := s.store.ListDomainsByOwnerPage(ctx, "org", orgID, limit, offset)
	return domains, total, mapStoreErr(err)
}

// OrgDomain resolves a domain only inside an organization where the caller
// has owner or administrator settings permission.
func (s *Service) OrgDomain(ctx context.Context, orgID, actorID int64, name string) (model.Domain, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermOrgSettings); err != nil {
		return model.Domain{}, err
	}
	domain, err := s.store.DomainByOwnerName(ctx, "org", orgID, name)
	return domain, mapStoreErr(err)
}

// OrgVerificationInstructions returns one organization's TXT proof.
func (s *Service) OrgVerificationInstructions(ctx context.Context, orgID, actorID int64, name string) (VerificationRecord, error) {
	domain, err := s.OrgDomain(ctx, orgID, actorID, name)
	if err != nil {
		return VerificationRecord{}, err
	}
	return s.verificationInstructions(ctx, domain, actorID)
}

// VerifyOrgDomain verifies ownership for one organization's named domain.
func (s *Service) VerifyOrgDomain(ctx context.Context, orgID, actorID int64, name string) (model.Domain, error) {
	domain, err := s.OrgDomain(ctx, orgID, actorID, name)
	if err != nil {
		return model.Domain{}, err
	}
	return s.verifyDomain(ctx, domain, actorID)
}

// RemoveOrgDomain releases one domain scoped to the organization.
func (s *Service) RemoveOrgDomain(ctx context.Context, orgID, actorID int64, name string) error {
	domain, err := s.OrgDomain(ctx, orgID, actorID, name)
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
	s.audit(ctx, orgID, store.EventDomainRemoved, model.ActorUser, actorID, 0, map[string]any{"domain": domain.Name})
	return nil
}

// ConfigureOrgDomainSSL configures SSL only for a domain in this organization.
func (s *Service) ConfigureOrgDomainSSL(ctx context.Context, orgID, actorID int64, name string, in DomainSSLInput) (model.Domain, error) {
	domain, err := s.OrgDomain(ctx, orgID, actorID, name)
	if err != nil {
		return model.Domain{}, err
	}
	return s.configureDomainSSL(ctx, domain, in, actorID)
}

// RenewOrgDomainSSL forces renewal of one enabled organization certificate.
func (s *Service) RenewOrgDomainSSL(ctx context.Context, orgID, actorID int64, name string) (model.Domain, error) {
	domain, err := s.OrgDomain(ctx, orgID, actorID, name)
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
	if err = s.issueDomainCertificate(ctx, domain, challengeType, nil, model.ActorUser, actorID); err != nil {
		return model.Domain{}, err
	}
	result, err := s.store.DomainByID(ctx, domain.ID)
	return result, mapStoreErr(err)
}
