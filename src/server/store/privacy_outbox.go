package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

type privacyCleanupItem struct {
	id        int64
	requestID string
	action    string
	ownerID   string
	attempts  int
	claimedBy string
}

// ProcessPrivacyCleanup claims and executes one registered cross-database
// cleanup action. Its action is idempotent, so an expired claim is safe to
// retry after a worker crash.
func (s *Store) ProcessPrivacyCleanup(ctx context.Context, worker string, at time.Time) (PrivacyRequest, bool, error) {
	if s.serverDB == nil || worker == "" {
		return PrivacyRequest{}, false, nil
	}
	at = at.UTC().Truncate(time.Second)
	item, err := s.claimPrivacyCleanup(ctx, worker, at)
	if errors.Is(err, ErrNotFound) {
		return PrivacyRequest{}, false, nil
	}
	if err != nil {
		return PrivacyRequest{}, false, err
	}
	if err := s.runPrivacyCleanup(ctx, item); err != nil {
		if retryErr := s.retryPrivacyCleanup(ctx, item, at); retryErr != nil {
			return PrivacyRequest{}, true, errors.Join(err, retryErr)
		}
		return PrivacyRequest{}, true, err
	}
	request, err := s.completePrivacyCleanup(ctx, item, worker, at)
	return request, true, err
}

func (s *Store) claimPrivacyCleanup(ctx context.Context, worker string, at time.Time) (privacyCleanupItem, error) {
	var item privacyCleanupItem
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var id int64
		cutoff := at.Add(-15 * time.Minute).Unix()
		if err := tx.QueryRowContext(ctx, `SELECT id FROM privacy_cleanup_outbox
			WHERE available_at <= ? AND (status = 'queued' OR (status = 'processing' AND claimed_at <= ?))
			ORDER BY available_at, id LIMIT 1`, at.Unix(), cutoff).Scan(&id); err != nil {
			return notFound(err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE privacy_cleanup_outbox SET status = 'processing',
			claimed_at = ?, claimed_by = ?, attempts = attempts + 1, updated_at = ?
			WHERE id = ? AND available_at <= ? AND (status = 'queued' OR (status = 'processing' AND claimed_at <= ?))`,
			at.Unix(), worker, at.Unix(), id, at.Unix(), cutoff)
		if err := affected(result, err); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT id, request_id, action, owner_id, attempts
			FROM privacy_cleanup_outbox WHERE id = ? AND claimed_by = ?`, id, worker).
			Scan(&item.id, &item.requestID, &item.action, &item.ownerID, &item.attempts)
		if err != nil {
			return err
		}
		item.claimedBy = worker
		return nil
	})
	return item, err
}

func (s *Store) runPrivacyCleanup(ctx context.Context, item privacyCleanupItem) error {
	switch item.action {
	case "delete_user_agents":
		_, err := database.ExecContext(ctx, s.serverDB, database.TimeoutWrite,
			`DELETE FROM agents WHERE scope = 'user' AND owner_id = ?`, item.ownerID)
		return err
	default:
		return fmt.Errorf("store: unknown privacy cleanup action %q", item.action)
	}
}

func (s *Store) retryPrivacyCleanup(ctx context.Context, item privacyCleanupItem, at time.Time) error {
	delay := time.Minute * time.Duration(1<<min(item.attempts-1, 10))
	if delay > 24*time.Hour {
		delay = 24 * time.Hour
	}
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, `UPDATE privacy_cleanup_outbox SET
		status = 'queued', available_at = ?, claimed_at = NULL, claimed_by = '', updated_at = ?
		WHERE id = ? AND status = 'processing' AND claimed_by = ?`,
		at.Add(delay).Unix(), at.Unix(), item.id, item.claimedBy)
	return err
}

func (s *Store) completePrivacyCleanup(ctx context.Context, item privacyCleanupItem, worker string, at time.Time) (PrivacyRequest, error) {
	var request PrivacyRequest
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE privacy_cleanup_outbox SET status = 'completed', owner_id = '',
			claimed_at = NULL, claimed_by = '', completed_at = ?, updated_at = ?
			WHERE id = ? AND status = 'processing' AND claimed_by = ?`, at.Unix(), at.Unix(), item.id, worker)
		if err := affected(result, err); err != nil {
			return err
		}
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM privacy_cleanup_outbox
			WHERE request_id = ? AND status <> 'completed'`, item.requestID).Scan(&pending); err != nil {
			return err
		}
		if pending == 0 {
			result, err = tx.ExecContext(ctx, `UPDATE privacy_requests SET status = 'completed', updated_at = ?,
				finished_at = ?, status_expires_at = ?, active_key = subject_ref || ':' || kind || ':' || id WHERE id = ? AND kind = 'delete'
				AND status = 'processing' AND user_id IS NULL`, at.Unix(), at.Unix(), at.Add(30*24*time.Hour).Unix(), item.requestID)
			if err := affected(result, err); err != nil {
				return err
			}
		}
		request, err = privacyRequestByID(ctx, tx, item.requestID)
		return err
	})
	return request, err
}

func privacyCleanupOwnerID(userID int64) string {
	return strconv.FormatInt(userID, 10)
}
