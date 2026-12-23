package service

import (
	"context"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

// ZoneQueryLogs returns paged query summaries only after confirming that the
// caller can read the organization and that the zone belongs to it.
func (s *Service) ZoneQueryLogs(ctx context.Context, orgID, actorID, zoneID int64, filter store.QueryLogFilter) ([]model.QueryLog, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	if _, err := s.store.ZoneByID(ctx, orgID, zoneID); err != nil {
		return nil, 0, mapStoreErr(err)
	}
	items, total, err := s.store.ListZoneQueryLogs(ctx, orgID, zoneID, filter)
	return items, total, mapStoreErr(err)
}

// OrganizationQueryAnalytics returns retained query counts and average
// latency after confirming that the caller can read the organization.
func (s *Service) OrganizationQueryAnalytics(ctx context.Context, orgID, actorID int64, since, until *time.Time) (model.OrgQueryAnalytics, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return model.OrgQueryAnalytics{}, err
	}
	result, err := s.store.OrganizationQueryAnalytics(ctx, orgID, since, until)
	return result, mapStoreErr(err)
}
