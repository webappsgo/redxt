package service

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
)

func TestPrivacyCleanupExpiresExportThenPrunesMetadataAfterThirtyDays(t *testing.T) {
	svc := newTestService(t)
	svc.dataDir = t.TempDir()
	now := time.Date(2026, 12, 4, 16, 0, 0, 0, time.UTC)
	svc.clock = func() time.Time { return now }
	account := newUser(t, svc, "privacy-cleanup")
	ctx := context.Background()
	if _, err := svc.store.CreateReauthProof(ctx, account.ID, "session:cleanup", now); err != nil {
		t.Fatalf("CreateReauthProof: %v", err)
	}
	request, created, err := svc.store.CreatePrivacyRequest(ctx, account.ID, "session:cleanup", "export", "", now)
	if err != nil || !created {
		t.Fatalf("CreatePrivacyRequest = %+v, created %t, error %v", request, created, err)
	}
	if processed, err := svc.ProcessPrivacyExport(ctx, "cleanup-worker"); err != nil || !processed {
		t.Fatalf("ProcessPrivacyExport = %t, error %v", processed, err)
	}
	ready, err := svc.store.PrivacyRequestByID(ctx, account.ID, request.ID)
	if err != nil || ready.Status != "ready" {
		t.Fatalf("ready export = %+v, error %v", ready, err)
	}

	now = now.Add(8 * 24 * time.Hour)
	if err := svc.CleanupPrivacyRequests(ctx); err != nil {
		t.Fatalf("CleanupPrivacyRequests after seven days: %v", err)
	}
	if _, err := os.Stat(ready.ExportPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired export file still exists, stat error %v", err)
	}
	expired, err := svc.store.PrivacyRequestByID(ctx, account.ID, request.ID)
	if err != nil || expired.Status != "expired" || expired.ExportPath != "" {
		t.Fatalf("expired request metadata = %+v, error %v", expired, err)
	}

	now = now.Add(21 * 24 * time.Hour)
	if err := svc.CleanupPrivacyRequests(ctx); err != nil {
		t.Fatalf("CleanupPrivacyRequests before metadata deadline: %v", err)
	}
	if _, err := svc.store.PrivacyRequestByID(ctx, account.ID, request.ID); err != nil {
		t.Fatalf("request metadata removed before 30 days from terminal state: %v", err)
	}
	now = now.Add(2 * 24 * time.Hour)
	if err := svc.CleanupPrivacyRequests(ctx); err != nil {
		t.Fatalf("CleanupPrivacyRequests after metadata deadline: %v", err)
	}
	if _, err := svc.store.PrivacyRequestByID(ctx, account.ID, request.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("terminal request metadata remains after 30 days: %v", err)
	}
}
