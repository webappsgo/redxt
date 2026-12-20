package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPendingUpdateRoundTripAndNoReplace(t *testing.T) {
	current := filepath.Join(t.TempDir(), "redxt")
	record := PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}
	if err := WritePendingUpdate(current, record); err != nil {
		t.Fatalf("WritePendingUpdate: %v", err)
	}
	got, err := ReadPendingUpdate(current)
	if err != nil {
		t.Fatalf("ReadPendingUpdate: %v", err)
	}
	if got == nil || got.PreviousVersion != record.PreviousVersion || got.AttemptedVersion != record.AttemptedVersion || got.InstallPath != current {
		t.Fatalf("pending record = %+v", got)
	}
	if err := WritePendingUpdate(current, record); !os.IsExist(err) {
		t.Fatalf("second WritePendingUpdate error = %v, want os.ErrExist", err)
	}
}

func TestAttemptMarkerIsConsumedOnlyOnce(t *testing.T) {
	dataDir := t.TempDir()
	const version = "20261204150000-beta"
	if err := WriteAttemptMarker(dataDir, version); err != nil {
		t.Fatalf("WriteAttemptMarker: %v", err)
	}
	consumed, err := ConsumeAttemptMarker(dataDir, version)
	if err != nil || !consumed {
		t.Fatalf("first ConsumeAttemptMarker = %v, %v; want true, nil", consumed, err)
	}
	consumed, err = ConsumeAttemptMarker(dataDir, version)
	if err != nil || consumed {
		t.Fatalf("replay ConsumeAttemptMarker = %v, %v; want false, nil", consumed, err)
	}
	attempt, err := UpdateMarkerPath(dataDir, version, "attempt")
	if err != nil {
		t.Fatal(err)
	}
	used, err := UpdateMarkerPath(dataDir, version, "attempt.consumed")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(attempt); !os.IsNotExist(err) {
		t.Fatalf("attempt file still exists after consume: %v", err)
	}
	if data, err := os.ReadFile(used); err != nil || strings.TrimSpace(string(data)) != version {
		t.Fatalf("consumed marker = %q, %v", data, err)
	}
}

func TestAttemptMarkerRequiresInstallOwnership(t *testing.T) {
	dataDir := t.TempDir()
	const version = "v1.2.4"
	if err := WriteAttemptMarker(dataDir, version); err != nil {
		t.Fatalf("WriteAttemptMarker: %v", err)
	}
	path, err := UpdateMarkerPath(dataDir, version, "attempt")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAttemptMarkerFile(path, info, func(string) bool { return false }); err == nil {
		t.Fatal("attempt marker owned by another principal was accepted")
	}
	if err := validateAttemptMarkerFile(path, info, func(string) bool { return true }); err != nil {
		t.Fatalf("owned private attempt marker was rejected: %v", err)
	}
}

func TestAttemptMarkerRejectsVersionMismatchAndTraversal(t *testing.T) {
	dataDir := t.TempDir()
	const version = "v1.2.4"
	path, err := UpdateMarkerPath(dataDir, version, "attempt")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("v1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if consumed, err := ConsumeAttemptMarker(dataDir, version); err == nil || consumed {
		t.Fatalf("mismatched attempt marker = %v, %v; want error", consumed, err)
	}
	if _, err := UpdateMarkerPath(dataDir, "../escape", "attempt"); err == nil {
		t.Fatal("path traversal version accepted")
	}
}

func TestReadyMarkerAndCleanup(t *testing.T) {
	dataDir := t.TempDir()
	const version = "v1.2.4"
	if err := WriteReadyMarker(dataDir, version); err != nil {
		t.Fatalf("WriteReadyMarker: %v", err)
	}
	if ready, err := HasReadyMarker(dataDir, version); err != nil || !ready {
		t.Fatalf("HasReadyMarker = %v, %v; want true, nil", ready, err)
	}
	if err := RemoveUpdateMarkers(dataDir, version); err != nil {
		t.Fatalf("RemoveUpdateMarkers: %v", err)
	}
	if ready, err := HasReadyMarker(dataDir, version); err != nil || ready {
		t.Fatalf("HasReadyMarker after cleanup = %v, %v; want false, nil", ready, err)
	}
}

func TestProcessPendingUpdateFinalizesReadyCandidate(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "redxt")
	dataDir := filepath.Join(root, "data")
	if err := os.WriteFile(current, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PreviousBinaryPath(current), []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(current, PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteReadyMarker(dataDir, "v1.2.4"); err != nil {
		t.Fatal(err)
	}
	result, err := ProcessPendingUpdate(current, dataDir, "v1.2.4", true)
	if err != nil || result.Candidate || !result.Finalized || result.RolledBack {
		t.Fatalf("ProcessPendingUpdate = %+v, %v; want finalized", result, err)
	}
	if _, err := os.Stat(PendingUpdatePath(current)); !os.IsNotExist(err) {
		t.Fatalf("pending record remains after finalization: %v", err)
	}
	if _, err := os.Stat(PreviousBinaryPath(current)); !os.IsNotExist(err) {
		t.Fatalf("previous binary remains after finalization: %v", err)
	}
}

func TestProcessPendingUpdateAcceptsOnlyMatchingCandidateEnvironmentMarker(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "redxt")
	dataDir := filepath.Join(root, "data")
	if err := os.WriteFile(current, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(current, PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}); err != nil {
		t.Fatal(err)
	}

	t.Setenv(AttemptEnvVar, "unrecognized")
	result, err := ProcessPendingUpdate(current, dataDir, "v1.2.4", false)
	if err == nil || result.Candidate {
		t.Fatalf("unrecognized marker result = %+v, %v; want ignored marker", result, err)
	}

	t.Setenv(AttemptEnvVar, "v1.2.4")
	result, err = ProcessPendingUpdate(current, dataDir, "v1.2.4", false)
	if err != nil || !result.Candidate || result.Finalized || result.RolledBack {
		t.Fatalf("matching marker result = %+v, %v; want update candidate", result, err)
	}
}

func TestProcessPendingUpdateClearsInterruptedPreparation(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "redxt")
	dataDir := filepath.Join(root, "data")
	if err := os.WriteFile(current, []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(current, PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteAttemptMarker(dataDir, "v1.2.4"); err != nil {
		t.Fatal(err)
	}
	result, err := ProcessPendingUpdate(current, dataDir, "v1.2.3", true)
	if err != nil || result != (PendingStartupResult{}) {
		t.Fatalf("ProcessPendingUpdate = %+v, %v; want clean no-op", result, err)
	}
	if _, err := os.Stat(PendingUpdatePath(current)); !os.IsNotExist(err) {
		t.Fatalf("pending record remains after incomplete preparation cleanup: %v", err)
	}
	content, err := os.ReadFile(current)
	if err != nil || string(content) != "previous" {
		t.Fatalf("current binary = %q, %v; want previous binary untouched", content, err)
	}
}

func TestProcessPendingUpdateRollsBackUnreadyCandidate(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "redxt")
	dataDir := filepath.Join(root, "data")
	if err := os.WriteFile(current, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PreviousBinaryPath(current), []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(current, PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	if err := WriteAttemptMarker(dataDir, "v1.2.4"); err != nil {
		t.Fatal(err)
	}
	result, err := ProcessPendingUpdate(current, dataDir, "v1.2.4", false)
	if err != nil || !result.Candidate || result.Finalized || result.RolledBack {
		t.Fatalf("first ProcessPendingUpdate = %+v, %v; want candidate", result, err)
	}
	attempt, err := UpdateMarkerPath(dataDir, "v1.2.4", "attempt")
	if err != nil {
		t.Fatal(err)
	}
	consumed, err := UpdateMarkerPath(dataDir, "v1.2.4", "attempt.consumed")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(attempt); !os.IsNotExist(err) {
		t.Fatalf("attempt marker remains after startup consumption: %v", err)
	}
	if _, err := os.Stat(consumed); err != nil {
		t.Fatalf("consumed marker missing after startup handoff: %v", err)
	}
	result, err = ProcessPendingUpdate(current, dataDir, "v1.2.4", true)
	if err != nil || result.Candidate || result.Finalized || !result.RolledBack {
		t.Fatalf("second ProcessPendingUpdate = %+v, %v; want rollback", result, err)
	}
	content, err := os.ReadFile(current)
	if err != nil || string(content) != "previous" {
		t.Fatalf("restored binary content = %q, %v", content, err)
	}
	if _, err := os.Stat(PendingUpdatePath(current)); !os.IsNotExist(err) {
		t.Fatalf("pending record remains after rollback: %v", err)
	}
}

func TestProcessPendingUpdateRejectsMismatchedConsumedAttemptMarker(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "redxt")
	dataDir := filepath.Join(root, "data")
	if err := os.WriteFile(current, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	previous := PreviousBinaryPath(current)
	if err := os.WriteFile(previous, []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(current, PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	consumed, err := UpdateMarkerPath(dataDir, "v1.2.4", "attempt.consumed")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(consumed), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(consumed, []byte("v1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ProcessPendingUpdate(current, dataDir, "v1.2.4", true); err == nil {
		t.Fatal("mismatched consumed attempt marker was accepted")
	}
	if _, err := os.Stat(PendingUpdatePath(current)); err != nil {
		t.Fatalf("pending record was removed after invalid marker: %v", err)
	}
	if _, err := os.Stat(previous); err != nil {
		t.Fatalf("previous binary was removed after invalid marker: %v", err)
	}
	content, err := os.ReadFile(current)
	if err != nil || string(content) != "candidate" {
		t.Fatalf("current binary after invalid marker = %q, %v; want candidate untouched", content, err)
	}
}

func TestProcessPendingUpdateFailsClosedWhenServiceCannotRecover(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "redxt")
	if err := os.WriteFile(current, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PreviousBinaryPath(current), []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(current, PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ProcessPendingUpdate(current, filepath.Join(root, "data"), "v1.2.4", false); err == nil {
		t.Fatal("unready candidate startup succeeded without an attempt marker or elevated recovery")
	}
	if _, err := os.Stat(PendingUpdatePath(current)); err != nil {
		t.Fatalf("fail-closed startup removed pending state: %v", err)
	}
}

func TestProcessPendingUpdateAllowsOwnedPerUserInstallRecovery(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "redxt")
	dataDir := filepath.Join(root, "data")
	if err := os.WriteFile(current, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PreviousBinaryPath(current), []byte("previous"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(current, PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0o700); err != nil {
		t.Fatal(err)
	}
	consumed, err := UpdateMarkerPath(dataDir, "v1.2.4", "attempt.consumed")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(consumed, []byte("v1.2.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ProcessPendingUpdate(current, dataDir, "v1.2.4", false)
	if err != nil || !result.RolledBack || result.Candidate {
		t.Fatalf("ProcessPendingUpdate = %+v, %v; want per-user rollback", result, err)
	}
	got, err := os.ReadFile(current)
	if err != nil || string(got) != "previous" {
		t.Fatalf("restored binary = %q, %v; want previous", got, err)
	}
}

func TestProcessPendingUpdateRequiresMatchingCandidateVersion(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "redxt")
	if err := os.WriteFile(current, []byte("candidate"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WritePendingUpdate(current, PendingUpdate{PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4", Attempt: "v1.2.4"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ProcessPendingUpdate(current, t.TempDir(), "v1.2.5", true); err == nil {
		t.Fatal("mismatched running version accepted pending update state")
	}
}
