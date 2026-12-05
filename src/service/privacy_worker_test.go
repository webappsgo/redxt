package service

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
)

func TestPrivacyExportWorkerWritesEncryptedPrivateFileAndServesOwnedReadyExport(t *testing.T) {
	svc := newTestService(t)
	svc.dataDir = t.TempDir()
	account := newUser(t, svc, "privacy-worker")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := svc.store.CreateReauthProof(ctx, account.ID, "session:worker", now); err != nil {
		t.Fatalf("CreateReauthProof: %v", err)
	}
	request, created, err := svc.store.CreatePrivacyRequest(ctx, account.ID, "session:worker", "export", "", now)
	if err != nil || !created {
		t.Fatalf("CreatePrivacyRequest = %+v, created %t, error %v", request, created, err)
	}

	processed, err := svc.ProcessPrivacyExport(ctx, "worker-node")
	if err != nil || !processed {
		t.Fatalf("ProcessPrivacyExport = %t, error %v", processed, err)
	}
	ready, err := svc.store.PrivacyRequestByID(ctx, account.ID, request.ID)
	if err != nil || ready.Status != "ready" || ready.ExportSize < 1 {
		t.Fatalf("ready export request = %+v, error %v", ready, err)
	}
	info, err := os.Stat(ready.ExportPath)
	if err != nil {
		t.Fatalf("stat export: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("export mode = %o, want 600", info.Mode().Perm())
	}
	encoded, err := os.ReadFile(ready.ExportPath)
	if err != nil {
		t.Fatalf("read encrypted export: %v", err)
	}
	if strings.Contains(string(encoded), account.Email) {
		t.Fatal("export file contains plaintext personal data")
	}

	data, err := svc.UserDataExport(ctx, account.ID, request.ID)
	if err != nil || !strings.Contains(string(data), account.Email) {
		t.Fatalf("UserDataExport contains own profile: error %v", err)
	}
	if _, err := svc.UserDataExport(ctx, account.ID+1, request.ID); err == nil || err != ErrNotFound {
		t.Fatalf("another account downloaded export: %v", err)
	}
	if _, err := svc.UserDataExport(ctx, account.ID, "../"+request.ID); err == nil || err != ErrNotFound {
		t.Fatalf("path-like export ID accepted: %v", err)
	}
	if _, err := svc.store.FailPrivacyRequest(ctx, request.ID, "worker-node", "failed", now.Add(time.Minute)); err == nil || err != store.ErrNotFound {
		t.Fatalf("ready export was changed by stale worker: %v", err)
	}
}
