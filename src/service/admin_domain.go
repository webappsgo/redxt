package service

import (
	"context"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/ssl"
)

// AdminListDomains returns the bounded custom-domain inventory.
func (s *Service) AdminListDomains(ctx context.Context, limit, offset int) ([]model.Domain, int, error) {
	domains, total, err := s.store.ListAllDomains(ctx, limit, offset)
	return domains, total, mapStoreErr(err)
}

// AdminDomain loads any domain by its canonical hostname.
func (s *Service) AdminDomain(ctx context.Context, name string) (model.Domain, error) {
	domain, err := s.store.DomainByName(ctx, name)
	return domain, mapStoreErr(err)
}

// AdminSuspendDomain removes any custom domain from service.
func (s *Service) AdminSuspendDomain(ctx context.Context, name, reason string, adminID int64) error {
	domain, err := s.AdminDomain(ctx, name)
	if err != nil {
		return err
	}
	if err = s.store.SuspendDomain(ctx, domain.ID, reason); err != nil {
		return mapStoreErr(err)
	}
	s.invalidateDomainResolutionCache(domain.Name)
	s.recordAdminDomainAudit(ctx, domain.ID, store.EventDomainSuspended, adminID, map[string]any{"reason": reason})
	return nil
}

// AdminUnsuspendDomain restores a verified suspended domain.
func (s *Service) AdminUnsuspendDomain(ctx context.Context, name string, adminID int64) error {
	domain, err := s.AdminDomain(ctx, name)
	if err != nil {
		return err
	}
	if !domain.Verified() {
		return ErrForbidden
	}
	if err = s.store.ActivateDomain(ctx, domain.ID); err != nil {
		return mapStoreErr(err)
	}
	s.invalidateDomainResolutionCache(domain.Name)
	s.recordAdminDomainAudit(ctx, domain.ID, "domain.unsuspended", adminID, nil)
	return nil
}

// AdminDeleteDomain force-releases any claim while retaining the audit snapshot.
func (s *Service) AdminDeleteDomain(ctx context.Context, name string, adminID int64) error {
	domain, err := s.AdminDomain(ctx, name)
	if err != nil {
		return err
	}
	s.recordAdminDomainAudit(ctx, domain.ID, store.EventDomainDeleted, adminID, map[string]any{"reason": "admin_force_delete"})
	if err = s.store.DeleteDomain(ctx, domain.ID); err != nil {
		return mapStoreErr(err)
	}
	s.invalidateDomainResolutionCache(domain.Name)
	if s.certs != nil {
		s.certs.RemoveDomainCertificate(domain.Name)
	}
	return nil
}

// AdminRenewDomainSSL forces renewal for any enabled, verified domain.
func (s *Service) AdminRenewDomainSSL(ctx context.Context, name string, adminID int64) (model.Domain, error) {
	domain, err := s.AdminDomain(ctx, name)
	if err != nil {
		return model.Domain{}, err
	}
	if !domain.Verified() || !domain.SSLEnabled {
		return model.Domain{}, ErrForbidden
	}
	if s.certs == nil || !s.certs.ACMEEnabled() {
		return model.Domain{}, ErrDisabled
	}
	challengeType := ssl.ChallengeType(domain.SSLChallenge)
	if challengeType == "" {
		challengeType = s.certs.Challenge()
	}
	if err = s.issueDomainCertificate(ctx, domain, challengeType, nil, model.ActorAdmin, adminID); err != nil {
		return model.Domain{}, err
	}
	return s.store.DomainByID(ctx, domain.ID)
}

func (s *Service) recordAdminDomainAudit(ctx context.Context, domainID int64, event string, adminID int64, details map[string]any) {
	_ = s.store.RecordDomainAudit(ctx, model.AuditEntry{
		SubjectID: domainID, Event: event, ActorType: model.ActorAdmin, ActorID: adminID,
		Details: encodeDetails(details),
	})
}
