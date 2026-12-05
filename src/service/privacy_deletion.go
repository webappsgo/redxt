package service

import (
	"context"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
)

// ProcessPrivacyDeletion claims and processes one deletion whose cooling-off
// period has ended. Account deletion and request completion are atomic.
func (s *Service) ProcessPrivacyDeletion(ctx context.Context, worker string) (bool, error) {
	now := s.now().UTC().Truncate(time.Second)
	if _, _, err := s.store.RecoverAbandonedPrivacyRequests(ctx, now); err != nil {
		return false, err
	}
	request, err := s.store.ClaimPrivacyDeletion(ctx, worker, now)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := s.store.CompletePrivacyDeletion(ctx, request.ID, worker, now); err != nil {
		if _, failErr := s.store.FailPrivacyRequest(ctx, request.ID, worker, "deletion_failed", s.now()); failErr != nil {
			return true, errors.Join(err, failErr)
		}
		return true, err
	}
	return true, nil
}
