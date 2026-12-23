package database

import (
	"context"
	"database/sql"
	"fmt"
)

// OutboundWebhookDelivery is a queued summary payload and its durable attempt
// state. Endpoint URLs and signing secrets stay in the protected config store.
type OutboundWebhookDelivery struct {
	ID            string
	Role          string
	Transport     string
	Payload       []byte
	AttemptCount  int
	NextAttemptAt int64
	CreatedAt     int64
}

// EnqueueOutboundWebhook stores one event/transport pair idempotently.
func EnqueueOutboundWebhook(ctx context.Context, db *DB, delivery OutboundWebhookDelivery) error {
	if db == nil || delivery.ID == "" || delivery.Role == "" || delivery.Transport == "" || len(delivery.Payload) == 0 {
		return fmt.Errorf("database: invalid outbound webhook delivery")
	}
	_, err := ExecContext(ctx, db, TimeoutWrite, `
		INSERT INTO outbound_webhook_deliveries (id, role, transport, payload, next_attempt_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO NOTHING
	`, delivery.ID, delivery.Role, delivery.Transport, string(delivery.Payload), delivery.NextAttemptAt, delivery.CreatedAt)
	if err != nil {
		return fmt.Errorf("database: enqueue outbound webhook: %w", err)
	}
	return nil
}

// ClaimOutboundWebhook atomically leases the oldest due delivery to one worker.
func ClaimOutboundWebhook(ctx context.Context, db *DB, now, leaseUntil int64) (OutboundWebhookDelivery, bool, error) {
	if db == nil || leaseUntil <= now {
		return OutboundWebhookDelivery{}, false, fmt.Errorf("database: invalid outbound webhook lease")
	}
	rows, cancel, err := QueryContext(ctx, db, TimeoutWrite, `
		UPDATE outbound_webhook_deliveries
		SET claim_until = ?
		WHERE id IN (
			SELECT id FROM outbound_webhook_deliveries
			WHERE next_attempt_at <= ? AND claim_until <= ?
			ORDER BY next_attempt_at, created_at, id
			LIMIT 1
		)
		AND claim_until <= ?
		RETURNING id, role, transport, payload, attempt_count, next_attempt_at, created_at
	`, leaseUntil, now, now, now)
	if err != nil {
		return OutboundWebhookDelivery{}, false, fmt.Errorf("database: claim outbound webhook: %w", err)
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return OutboundWebhookDelivery{}, false, fmt.Errorf("database: scan outbound webhook claim: %w", err)
		}
		return OutboundWebhookDelivery{}, false, nil
	}
	var delivery OutboundWebhookDelivery
	if err := rows.Scan(&delivery.ID, &delivery.Role, &delivery.Transport, &delivery.Payload, &delivery.AttemptCount, &delivery.NextAttemptAt, &delivery.CreatedAt); err != nil {
		return OutboundWebhookDelivery{}, false, fmt.Errorf("database: scan outbound webhook claim: %w", err)
	}
	return delivery, true, nil
}

// CompleteOutboundWebhook removes a successfully delivered or permanently
// failed event from the queue.
func CompleteOutboundWebhook(ctx context.Context, db *DB, id string) error {
	if _, err := ExecContext(ctx, db, TimeoutWrite, `DELETE FROM outbound_webhook_deliveries WHERE id = ?`, id); err != nil {
		return fmt.Errorf("database: complete outbound webhook: %w", err)
	}
	return nil
}

// MarkOutboundWebhookAttempt records when a leased delivery starts sending.
func MarkOutboundWebhookAttempt(ctx context.Context, db *DB, id string, attemptedAt int64) error {
	if db == nil || id == "" || attemptedAt <= 0 {
		return fmt.Errorf("database: invalid outbound webhook attempt")
	}
	result, err := ExecContext(ctx, db, TimeoutWrite,
		`UPDATE outbound_webhook_deliveries SET last_attempt_at = ? WHERE id = ?`, attemptedAt, id)
	if err != nil {
		return fmt.Errorf("database: record outbound webhook attempt: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		if err != nil {
			return fmt.Errorf("database: verify outbound webhook attempt: %w", err)
		}
		return sql.ErrNoRows
	}
	return nil
}

// RetryOutboundWebhook persists one failed attempt and returns the item to the
// due queue at nextAttemptAt.
func RetryOutboundWebhook(ctx context.Context, db *DB, id string, attempts int, attemptedAt int64, status int, nextAttemptAt int64) error {
	if attempts < 1 || attemptedAt <= 0 || nextAttemptAt <= attemptedAt {
		return fmt.Errorf("database: invalid outbound webhook retry state")
	}
	result, err := ExecContext(ctx, db, TimeoutWrite, `
		UPDATE outbound_webhook_deliveries
		SET attempt_count = ?, last_attempt_at = ?, last_status = ?, next_attempt_at = ?, claim_until = 0
		WHERE id = ?
	`, attempts, attemptedAt, nullableWebhookStatus(status), nextAttemptAt, id)
	if err != nil {
		return fmt.Errorf("database: schedule outbound webhook retry: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		if err != nil {
			return fmt.Errorf("database: verify outbound webhook retry: %w", err)
		}
		return sql.ErrNoRows
	}
	return nil
}

func nullableWebhookStatus(status int) any {
	if status <= 0 {
		return nil
	}
	return status
}
