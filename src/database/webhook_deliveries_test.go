package database

import (
	"context"
	"database/sql"
	"testing"
)

func TestOutboundWebhookQueueClaimsRetriesAndCompletes(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	want := OutboundWebhookDelivery{
		ID: "0194f4e0-7c00-7abc-8def-0123456789ab", Role: "admin", Transport: "generic",
		Payload: []byte(`{"event":"backup_failed"}`), NextAttemptAt: 100, CreatedAt: 100,
	}
	if err := EnqueueOutboundWebhook(ctx, db, want); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if err := EnqueueOutboundWebhook(ctx, db, want); err != nil {
		t.Fatalf("idempotent enqueue: %v", err)
	}
	got, ok, err := ClaimOutboundWebhook(ctx, db, 100, 160)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if !ok || got.ID != want.ID || got.Role != want.Role || got.Transport != want.Transport || string(got.Payload) != string(want.Payload) {
		t.Fatalf("claimed delivery = %#v, ok = %v", got, ok)
	}
	if _, ok, err := ClaimOutboundWebhook(ctx, db, 100, 160); err != nil || ok {
		t.Fatalf("claimed delivery was available twice: ok=%v error=%v", ok, err)
	}
	if err := MarkOutboundWebhookAttempt(ctx, db, want.ID, 101); err != nil {
		t.Fatalf("record delivery attempt: %v", err)
	}
	var attemptedAt int64
	if err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&attemptedAt)
	}, `SELECT last_attempt_at FROM outbound_webhook_deliveries WHERE id = ?`, want.ID); err != nil || attemptedAt != 101 {
		t.Fatalf("last attempt timestamp = %d, error = %v", attemptedAt, err)
	}
	if err := RetryOutboundWebhook(ctx, db, want.ID, 1, 100, 503, 160); err != nil {
		t.Fatalf("schedule retry: %v", err)
	}
	if _, ok, err := ClaimOutboundWebhook(ctx, db, 159, 220); err != nil || ok {
		t.Fatalf("delivery was claimable before retry time: ok=%v error=%v", ok, err)
	}
	got, ok, err = ClaimOutboundWebhook(ctx, db, 160, 220)
	if err != nil || !ok || got.AttemptCount != 1 || got.NextAttemptAt != 160 {
		t.Fatalf("retry claim = %#v, ok=%v, error=%v", got, ok, err)
	}
	if err := CompleteOutboundWebhook(ctx, db, want.ID); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if _, ok, err := ClaimOutboundWebhook(ctx, db, 220, 280); err != nil || ok {
		t.Fatalf("completed delivery remained claimable: ok=%v error=%v", ok, err)
	}
}
