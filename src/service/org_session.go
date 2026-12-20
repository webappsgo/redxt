package service

import (
	"context"
	"errors"

	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// ListOrgSessions returns active sessions after requiring an organization
// owner or admin role.
func (s *Service) ListOrgSessions(ctx context.Context, orgID, actorID int64, limit, offset int) ([]store.OrgSession, int, error) {
	access, err := s.Access(ctx, orgID, actorID)
	if err != nil {
		return nil, 0, err
	}
	if access.Role != user.RoleOwner && access.Role != user.RoleAdmin {
		return nil, 0, ErrForbidden
	}
	items, total, err := s.store.ListOrgSessions(ctx, orgID, limit, offset)
	if err != nil {
		return nil, 0, mapStoreErr(err)
	}
	return items, total, nil
}

// RevokeOrgSession ends an active organization member session. The store
// rechecks authorization and prevents admins from ending the owner's session.
func (s *Service) RevokeOrgSession(ctx context.Context, orgID, actorID int64, sessionID string) error {
	access, err := s.Access(ctx, orgID, actorID)
	if err != nil {
		return err
	}
	if access.Role != user.RoleOwner && access.Role != user.RoleAdmin {
		return ErrForbidden
	}
	err = s.store.RevokeOrgSession(ctx, orgID, actorID, sessionID)
	if errors.Is(err, store.ErrOrgSessionForbidden) {
		return ErrForbidden
	}
	return mapStoreErr(err)
}
