package service

import (
	"context"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
)

// ProcessPrivacyDeletion drains one pending cross-database cleanup action or
// processes one deletion whose cooling-off period has ended.
func (s *Service) ProcessPrivacyDeletion(ctx context.Context, worker string) (bool, error) {
	now := s.now().UTC().Truncate(time.Second)
	completed, processed, err := s.store.ProcessPrivacyCleanup(ctx, worker, now)
	if err != nil {
		return processed, err
	}
	if completed.Status == "completed" {
		s.auditPrivacyRequest(ctx, "compliance.data_deletion_completed", completed, "completed")
	}
	_, failed, err := s.store.RecoverAbandonedPrivacyRequests(ctx, now)
	if err != nil {
		return false, err
	}
	for _, request := range failed {
		s.auditPrivacyRequest(ctx, "compliance.data_request_failed", request, "failed")
	}
	request, err := s.store.ClaimPrivacyDeletion(ctx, worker, now)
	if errors.Is(err, store.ErrNotFound) {
		return processed, nil
	}
	if err != nil {
		return false, err
	}
	if err := s.store.CompletePrivacyDeletion(ctx, request.ID, worker, now); err != nil {
		failed, failErr := s.store.FailPrivacyRequest(ctx, request.ID, worker, "deletion_failed", s.now())
		if failErr != nil {
			return true, errors.Join(err, failErr)
		}
		s.auditPrivacyRequest(ctx, "compliance.data_request_failed", failed, "failed")
		return true, err
	}
	completed, drained, err := s.store.ProcessPrivacyCleanup(ctx, worker, now)
	if err != nil {
		return true, err
	}
	if drained && completed.Status == "completed" {
		s.auditPrivacyRequest(ctx, "compliance.data_deletion_completed", completed, "completed")
	} else if !drained {
		s.auditPrivacyRequest(ctx, "compliance.data_deletion_completed", request, "completed")
	}
	return true, nil
}
