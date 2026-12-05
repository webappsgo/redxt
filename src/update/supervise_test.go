package update

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
	if err := superviseManualUpdate(dataDir, currentPath, "v1.2.4", "redxt"); err != nil {
		t.Fatalf("superviseManualUpdate() error = %v", err)
	}
	for _, path := range []string{PreviousBinaryPath(currentPath), PendingUpdatePath(currentPath)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("finalized update state %s remains: %v", filepath.Base(path), err)
		}
	}
}
