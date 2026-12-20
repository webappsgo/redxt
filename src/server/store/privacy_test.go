package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPrivacyRequestCreationIsIdempotentAndClaimedOnce(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "privacy-request", "privacy-request@example.test")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	if _, err := s.CreateReauthProof(ctx, account.ID, "session:privacy", now); err != nil {
		t.Fatalf("CreateReauthProof: %v", err)
	}
	first, created, err := s.CreatePrivacyRequest(ctx, account.ID, "session:privacy", "export", "", now)
	if err != nil || !created || first.Status != "queued" || first.Kind != "export" || first.ID == "" || first.SubjectID == "" {
		t.Fatalf("CreatePrivacyRequest = %+v, created %t, error %v", first, created, err)
	}
	if _, err := s.CreateReauthProof(ctx, account.ID, "session:privacy", now.Add(time.Minute)); err != nil {
		t.Fatalf("CreateReauthProof for duplicate: %v", err)
	}
	second, created, err := s.CreatePrivacyRequest(ctx, account.ID, "session:privacy", "export", "", now.Add(time.Minute))
	if err != nil || created || second.ID != first.ID || second.SubjectID != first.SubjectID {
		t.Fatalf("duplicate CreatePrivacyRequest = %+v, created %t, error %v", second, created, err)
	}
	if _, _, err := s.CreatePrivacyRequest(ctx, account.ID, "session:privacy", "export", "", now.Add(2*time.Minute)); !errors.Is(err, ErrProofRequired) {
		t.Fatalf("request without a fresh proof = %v, want ErrProofRequired", err)
	}
	if _, err := s.PrivacyRequestByID(ctx, account.ID+1, first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("request visible to another account: %v", err)
	}

	claimed, err := s.ClaimPrivacyRequest(ctx, "worker-a", now.Add(2*time.Minute))
	if err != nil || claimed.ID != first.ID || claimed.Status != "processing" || claimed.Attempts != 1 || claimed.ClaimedBy != "worker-a" {
		t.Fatalf("ClaimPrivacyRequest = %+v, error %v", claimed, err)
	}
	if _, err := s.ClaimPrivacyRequest(ctx, "worker-b", now.Add(2*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second worker claimed same request: %v", err)
	}
	if _, err := s.FailPrivacyRequest(ctx, first.ID, "worker-a", "test_terminal", now.Add(3*time.Minute)); err != nil {
		t.Fatalf("FailPrivacyRequest: %v", err)
	}
	if _, err := s.CreateReauthProof(ctx, account.ID, "session:privacy", now.Add(4*time.Minute)); err != nil {
		t.Fatalf("CreateReauthProof for second export: %v", err)
	}
	third, created, err := s.CreatePrivacyRequest(ctx, account.ID, "session:privacy", "export", "", now.Add(4*time.Minute))
	if err != nil || !created || third.ID == first.ID || third.SubjectID != first.SubjectID {
		t.Fatalf("second completed request = %+v, created %t, error %v", third, created, err)
	}
	var mappedSubject string
	if err := s.DB().QueryRow(`SELECT subject_ref FROM privacy_subjects WHERE user_id = ?`, account.ID).Scan(&mappedSubject); err != nil || mappedSubject != first.SubjectID {
		t.Fatalf("stable privacy subject mapping = %q, %v", mappedSubject, err)
	}
}

func TestPrivacyDeletionCancellationConsumesBoundProof(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "privacy-delete", "privacy-delete@example.test")
	now := time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC)
	if _, err := s.CreateReauthProof(ctx, account.ID, "session:delete", now); err != nil {
		t.Fatalf("CreateReauthProof for request: %v", err)
	}
	capabilityHash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	request, created, err := s.CreatePrivacyRequest(ctx, account.ID, "session:delete", "delete", capabilityHash, now)
	if err != nil || !created || !request.AvailableAt.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("CreatePrivacyRequest = %+v, created %t, error %v", request, created, err)
	}
	if _, err := s.ClaimPrivacyRequest(ctx, "early-worker", now.Add(23*time.Hour+59*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deletion claimed during cooling-off period: %v", err)
	}
	if _, err := s.CreateReauthProof(ctx, account.ID, "session:delete", now.Add(time.Minute)); err != nil {
		t.Fatalf("CreateReauthProof for cancel: %v", err)
	}
	cancelled, err := s.CancelPrivacyDeletion(ctx, account.ID, "session:delete", request.ID, now.Add(time.Minute))
	if err != nil || cancelled.Status != "cancelled" || cancelled.TerminalAt.IsZero() {
		t.Fatalf("CancelPrivacyDeletion = %+v, error %v", cancelled, err)
	}
	if _, err := s.CancelPrivacyDeletion(ctx, account.ID, "session:delete", request.ID, now.Add(2*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed cancellation = %v, want ErrNotFound", err)
	}
	status, err := s.ConsumePrivacyStatusCapability(ctx, request.ID, capabilityHash, now.Add(2*time.Minute))
	if err != nil || status.Status != "cancelled" || status.StatusCapabilityHash != capabilityHash {
		t.Fatalf("ConsumePrivacyStatusCapability = %+v, error %v", status, err)
	}
	if _, err := s.ConsumePrivacyStatusCapability(ctx, request.ID, capabilityHash, now.Add(3*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("status capability replay = %v, want ErrNotFound", err)
	}
}

func TestPrivacyExportCompletionAndFailure(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "privacy-export-state", "privacy-export-state@example.test")
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	if _, err := s.CreateReauthProof(ctx, account.ID, "session:export-state", now); err != nil {
		t.Fatalf("CreateReauthProof: %v", err)
	}
	request, _, err := s.CreatePrivacyRequest(ctx, account.ID, "session:export-state", "export", "", now)
	if err != nil {
		t.Fatalf("CreatePrivacyRequest: %v", err)
	}
	if _, err := s.ClaimPrivacyRequest(ctx, "export-worker", now.Add(time.Minute)); err != nil {
		t.Fatalf("ClaimPrivacyRequest: %v", err)
	}
	ready, err := s.CompletePrivacyExport(ctx, request.ID, "export-worker", "/private/exports/export.json.enc", 128, now.Add(2*time.Minute))
	if err != nil || ready.Status != "ready" || ready.ExportSize != 128 || ready.ReadyAt.IsZero() || ready.ClaimedBy != "" {
		t.Fatalf("CompletePrivacyExport = %+v, error %v", ready, err)
	}
	if _, err := s.FailPrivacyRequest(ctx, request.ID, "export-worker", "export_failed", now.Add(3*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("completed export was changed to failed: %v", err)
	}

	account2 := makeUser(t, s, "privacy-export-fail", "privacy-export-fail@example.test")
	if _, err := s.CreateReauthProof(ctx, account2.ID, "session:export-fail", now); err != nil {
		t.Fatalf("CreateReauthProof for failure: %v", err)
	}
	failedRequest, _, err := s.CreatePrivacyRequest(ctx, account2.ID, "session:export-fail", "export", "", now)
	if err != nil {
		t.Fatalf("CreatePrivacyRequest for failure: %v", err)
	}
	if _, err := s.ClaimPrivacyRequest(ctx, "failed-worker", now.Add(time.Minute)); err != nil {
		t.Fatalf("ClaimPrivacyRequest for failure: %v", err)
	}
	failed, err := s.FailPrivacyRequest(ctx, failedRequest.ID, "failed-worker", "export_failed", now.Add(2*time.Minute))
	if err != nil || failed.Status != "failed" || failed.ErrorCode != "export_failed" || failed.TerminalAt.IsZero() {
		t.Fatalf("FailPrivacyRequest = %+v, error %v", failed, err)
	}
}

func TestPrivacyRequestRecoveryFailsAfterThreeLostWorkers(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	account := makeUser(t, s, "privacy-retry", "privacy-retry@example.test")
	now := time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC)
	if _, err := s.CreateReauthProof(ctx, account.ID, "session:retry", now); err != nil {
		t.Fatalf("CreateReauthProof: %v", err)
	}
	request, _, err := s.CreatePrivacyRequest(ctx, account.ID, "session:retry", "export", "", now)
	if err != nil {
		t.Fatalf("CreatePrivacyRequest: %v", err)
	}
	at := now
	for attempt := 1; attempt <= 3; attempt++ {
		claimed, err := s.ClaimPrivacyRequest(ctx, "worker", at)
		if err != nil || claimed.Attempts != attempt {
			t.Fatalf("claim attempt %d = %+v, error %v", attempt, claimed, err)
		}
		recoveredAt := at.Add(16 * time.Minute)
		requeued, failed, err := s.RecoverAbandonedPrivacyRequests(ctx, recoveredAt)
		if err != nil {
			t.Fatalf("recover attempt %d: %v", attempt, err)
		}
		if attempt < 3 && (requeued != 1 || len(failed) != 0) {
			t.Fatalf("recovery after attempt %d = requeued %d, failed %d", attempt, requeued, len(failed))
		}
		if attempt == 3 && (requeued != 0 || len(failed) != 1 || failed[0].ID != request.ID || failed[0].SubjectID != request.SubjectID || failed[0].Status != "failed") {
			t.Fatalf("final recovery = requeued %d, failed %+v", requeued, failed)
		}
		at = recoveredAt.Add(time.Minute)
	}
	stored, err := s.PrivacyRequestByID(ctx, account.ID, request.ID)
	if err != nil || stored.Status != "failed" || stored.ErrorCode != "worker_lost" || stored.TerminalAt.IsZero() {
		t.Fatalf("final request = %+v, error %v", stored, err)
	}
}
