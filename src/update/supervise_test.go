package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFinishManualRollbackRestartsAfterNoticeFailure(t *testing.T) {
	restarted := false
	var events []ManualUpdateAuditEvent
	err := finishManualRollback("v1.2.4", "v1.2.3", true, errors.New("write denied"), func() error {
		restarted = true
		return nil
	}, func(event, previousVersion, failureStage, reason string) {
		events = append(events, ManualUpdateAuditEvent{
			Event: event, PreviousVersion: previousVersion,
			AttemptedVersion: "v1.2.4", FailureStage: failureStage, Reason: reason,
		})
	})
	if !restarted {
		t.Fatal("rollback notice failure prevented the restored service restart")
	}
	if err == nil || !strings.Contains(err.Error(), "write rollback notification") || !strings.Contains(err.Error(), "was rolled back") {
		t.Fatalf("finishManualRollback() error = %v, want notification and rollback errors", err)
	}
	if len(events) != 2 || events[0].Event != "update.rollback_failed" || events[0].FailureStage != "notification" || events[1].Event != "update.rollback_completed" {
		t.Fatalf("rollback audit events = %#v, want notification failure followed by completed rollback", events)
	}
}

func TestWaitForReadyMarker(t *testing.T) {
	dataDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		time.Sleep(20 * time.Millisecond)
		_ = WriteReadyMarker(dataDir, "v1.2.4")
	}()
	ready, err := waitForReadyMarker(ctx, dataDir, "v1.2.4")
	if err != nil || !ready {
		t.Fatalf("waitForReadyMarker() = %v, %v; want true, nil", ready, err)
	}
}

func TestWaitForReadyMarkerTimesOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	ready, err := waitForReadyMarker(ctx, t.TempDir(), "v1.2.4")
	if err != nil || ready {
		t.Fatalf("waitForReadyMarker() = %v, %v; want false, nil", ready, err)
	}
}

func TestSuperviseManualUpdateFinalizesReadyCandidate(t *testing.T) {
	root := t.TempDir()
	currentPath := filepath.Join(root, "redxt")
	dataDir := filepath.Join(root, "data")
	if err := os.WriteFile(currentPath, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PreviousBinaryPath(currentPath), []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(currentPath, PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteReadyMarker(dataDir, "v1.2.4"); err != nil {
		t.Fatal(err)
	}
	var events []ManualUpdateAuditEvent
	if err := superviseManualUpdate(dataDir, currentPath, "v1.2.4", "redxt", func(event ManualUpdateAuditEvent) {
		events = append(events, event)
	}); err != nil {
		t.Fatalf("superviseManualUpdate() error = %v", err)
	}
	if len(events) != 1 || events[0].Event != "update.installed" || events[0].PreviousVersion != "v1.2.3" || events[0].AttemptedVersion != "v1.2.4" {
		t.Fatalf("supervised update audit events = %#v", events)
	}
	for _, path := range []string{PreviousBinaryPath(currentPath), PendingUpdatePath(currentPath)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("finalized update state %s remains: %v", filepath.Base(path), err)
		}
	}
}

func TestSuperviseManualUpdateRollsBackUnreadyPerUserCandidate(t *testing.T) {
	root := t.TempDir()
	currentPath := filepath.Join(root, "redxt")
	dataDir := filepath.Join(root, "data")
	if err := os.WriteFile(currentPath, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PreviousBinaryPath(currentPath), []byte("previous"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(currentPath, PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteAttemptMarker(dataDir, "v1.2.4"); err != nil {
		t.Fatal(err)
	}
	if consumed, err := ConsumeAttemptMarker(dataDir, "v1.2.4"); err != nil || !consumed {
		t.Fatalf("ConsumeAttemptMarker() = %t, %v; want consumed attempt", consumed, err)
	}
	var events []ManualUpdateAuditEvent
	stopCalled := false
	restartCalled := false
	err := superviseManualUpdateUsing(dataDir, currentPath, "v1.2.4", "redxt", 10*time.Millisecond,
		func(string) error {
			stopCalled = true
			return nil
		},
		func(string) error {
			restartCalled = true
			content, err := os.ReadFile(currentPath)
			if err != nil || string(content) != "previous" {
				t.Errorf("restart observed current binary %q, %v; want restored previous binary", content, err)
			}
			return nil
		},
		func(event ManualUpdateAuditEvent) { events = append(events, event) },
	)
	if err == nil || !strings.Contains(err.Error(), "was rolled back") {
		t.Fatalf("superviseManualUpdateUsing() error = %v, want rolled-back release error", err)
	}
	if !stopCalled || !restartCalled {
		t.Fatalf("service lifecycle stop=%t restart=%t; want both called", stopCalled, restartCalled)
	}
	if len(events) != 2 || events[0].Event != "update.rollback_started" || events[1].Event != "update.rolled_back" {
		t.Fatalf("rollback audit events = %#v, want started then rolled_back", events)
	}
	for _, path := range []string{PreviousBinaryPath(currentPath), PendingUpdatePath(currentPath)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("rolled-back update state %s remains: %v", filepath.Base(path), err)
		}
	}
	marker, err := UpdateMarkerPath(dataDir, "v1.2.4", "attempt.consumed")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("consumed attempt marker remains after rollback: %v", err)
	}
	info, err := os.Stat(currentPath)
	if err != nil || info.Mode().Perm() != 0o750 {
		t.Fatalf("restored binary mode = %v, %v; want 0750", info, err)
	}
}
