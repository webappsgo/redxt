package service

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/store"
)

func TestPrivacyExportWorkerWritesEncryptedPrivateFileAndServesOwnedReadyExport(t *testing.T) {
	svc := newTestService(t)
	svc.dataDir = t.TempDir()
	account := newUser(t, svc, "privacy-worker")
	var auditEvents []struct {
		event   string
		details map[string]any
	}
	svc.privacyAudit = func(_ context.Context, event string, details map[string]any) error {
		auditEvents = append(auditEvents, struct {
			event   string
			details map[string]any
		}{event: event, details: details})
		return nil
	}
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := svc.store.CreateReauthProof(ctx, account.ID, "session:worker", now); err != nil {
		t.Fatalf("CreateReauthProof: %v", err)
	}
	accepted, err := svc.RequestUserData(ctx, account.ID, "session:worker", "export", false)
	if err != nil || accepted.Request.ID == "" {
		t.Fatalf("RequestUserData = %+v, error %v", accepted, err)
	}
	request := accepted.Request
	if len(auditEvents) != 1 || auditEvents[0].event != "compliance.data_request_created" ||
		auditEvents[0].details["request_id"] != request.ID || auditEvents[0].details["subject_id"] != request.SubjectID ||
		auditEvents[0].details["state"] != "queued" {
		t.Fatalf("request audit events = %+v", auditEvents)
	}

	processed, err := svc.ProcessPrivacyExport(ctx, "worker-node")
	if err != nil || !processed {
		t.Fatalf("ProcessPrivacyExport = %t, error %v", processed, err)
	}
	if len(auditEvents) != 2 || auditEvents[1].event != "compliance.data_export_ready" ||
		auditEvents[1].details["request_id"] != request.ID || auditEvents[1].details["subject_id"] != request.SubjectID ||
		auditEvents[1].details["state"] != "ready" || auditEvents[1].details["export_size"] == nil {
		t.Fatalf("privacy audit events = %+v", auditEvents)
	}
	for _, event := range auditEvents {
		if strings.Contains(strings.ToLower(fmt.Sprint(event.details)), strings.ToLower(account.Email)) {
			t.Fatalf("privacy audit contains account identity: %+v", event.details)
		}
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

func TestPrivacyDeletionLifecycleAuditUsesOpaqueIdentifiers(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "privacy-audit-delete")
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	svc.clock = func() time.Time { return now }
	var events []struct {
		name    string
		details map[string]any
	}
	svc.privacyAudit = func(_ context.Context, event string, details map[string]any) error {
		events = append(events, struct {
			name    string
			details map[string]any
		}{name: event, details: details})
		return nil
	}
	ctx := context.Background()
	binding := "session:privacy-audit"
	if _, err := svc.store.CreateReauthProof(ctx, account.ID, binding, now); err != nil {
		t.Fatalf("CreateReauthProof for initial request: %v", err)
	}
	first, err := svc.RequestUserData(ctx, account.ID, binding, "delete", true)
	if err != nil {
		t.Fatalf("RequestUserData for cancellation: %v", err)
	}
	if _, err := svc.store.CreateReauthProof(ctx, account.ID, binding, now); err != nil {
		t.Fatalf("CreateReauthProof for cancellation: %v", err)
	}
	if _, err := svc.CancelUserDataDeletion(ctx, account.ID, binding, first.Request.ID); err != nil {
		t.Fatalf("CancelUserDataDeletion: %v", err)
	}
	if _, err := svc.store.CreateReauthProof(ctx, account.ID, binding, now); err != nil {
		t.Fatalf("CreateReauthProof for second request: %v", err)
	}
	second, err := svc.RequestUserData(ctx, account.ID, binding, "delete", true)
	if err != nil {
		t.Fatalf("RequestUserData for completion: %v", err)
	}
	if _, err := svc.store.DB().ExecContext(ctx, `UPDATE privacy_requests SET run_after = ? WHERE id = ?`, now.Unix(), second.Request.ID); err != nil {
		t.Fatalf("make deletion request eligible: %v", err)
	}
	processed, err := svc.ProcessPrivacyDeletion(ctx, "privacy-audit-worker")
	if err != nil || !processed {
		t.Fatalf("ProcessPrivacyDeletion = %t, %v", processed, err)
	}
	if len(events) != 4 {
		t.Fatalf("privacy lifecycle events = %+v", events)
	}
	wantNames := []string{
		"compliance.data_request_created", "compliance.data_request_cancelled",
		"compliance.data_request_created", "compliance.data_deletion_completed",
	}
	for i, want := range wantNames {
		if events[i].name != want || events[i].details["subject_id"] != first.Request.SubjectID ||
			events[i].details["state"] == "" || strings.Contains(fmt.Sprint(events[i].details), account.Email) {
			t.Fatalf("privacy lifecycle event %d = %+v, want %q with opaque subject only", i, events[i], want)
		}
	}
	if events[1].details["request_id"] != first.Request.ID || events[3].details["request_id"] != second.Request.ID || events[3].details["state"] != "completed" {
		t.Fatalf("privacy cancellation/completion events = %+v", events)
	}
}

func TestPrivacyDeletionFailureAuditUsesOpaqueIdentifiers(t *testing.T) {
	svc := newTestService(t)
	account := newUser(t, svc, "privacy-audit-failure")
	now := time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)
	svc.clock = func() time.Time { return now }
	var events []struct {
		name    string
		details map[string]any
	}
	svc.privacyAudit = func(_ context.Context, event string, details map[string]any) error {
		events = append(events, struct {
			name    string
			details map[string]any
		}{name: event, details: details})
		return nil
	}
	ctx := context.Background()
	binding := "session:privacy-audit-failure"
	if _, err := svc.store.CreateReauthProof(ctx, account.ID, binding, now); err != nil {
		t.Fatalf("CreateReauthProof: %v", err)
	}
	request, err := svc.RequestUserData(ctx, account.ID, binding, "delete", true)
	if err != nil {
		t.Fatalf("RequestUserData: %v", err)
	}
	if _, err := svc.store.DB().ExecContext(ctx, `UPDATE privacy_requests SET run_after = ? WHERE id = ?`, now.Unix(), request.Request.ID); err != nil {
		t.Fatalf("make deletion request eligible: %v", err)
	}
	if _, err := svc.store.DB().ExecContext(ctx, `CREATE TRIGGER privacy_audit_abort BEFORE DELETE ON users WHEN OLD.id = `+strconv.FormatInt(account.ID, 10)+` BEGIN SELECT RAISE(ABORT, 'injected failure'); END`); err != nil {
		t.Fatalf("create deletion failure trigger: %v", err)
	}
	processed, err := svc.ProcessPrivacyDeletion(ctx, "privacy-audit-failure-worker")
	if err == nil || !processed {
		t.Fatalf("ProcessPrivacyDeletion = %t, %v; want terminal failure", processed, err)
	}
	if len(events) != 2 || events[1].name != "compliance.data_request_failed" ||
		events[1].details["request_id"] != request.Request.ID || events[1].details["subject_id"] != request.Request.SubjectID ||
		events[1].details["state"] != "failed" || strings.Contains(fmt.Sprint(events[1].details), account.Email) {
		t.Fatalf("privacy failure audit events = %+v", events)
	}
}
