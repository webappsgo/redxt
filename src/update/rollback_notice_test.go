package update

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRollbackNoticeIsClaimedOnceAndRemovedAfterDelivery(t *testing.T) {
	dataDir := t.TempDir()
	notice := RollbackNotice{
		PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4",
		FailureStage: "readiness", Reason: "candidate_did_not_reach_readiness",
	}
	if err := WriteRollbackNotice(dataDir, notice); err != nil {
		t.Fatalf("WriteRollbackNotice: %v", err)
	}
	claimed, err := ClaimRollbackNotice(dataDir)
	if err != nil || claimed == nil || *claimed != notice {
		t.Fatalf("ClaimRollbackNotice() = %#v, %v; want %#v, nil", claimed, err, notice)
	}
	second, err := ClaimRollbackNotice(dataDir)
	if err != nil || second != nil {
		t.Fatalf("second ClaimRollbackNotice() = %#v, %v; want nil, nil", second, err)
	}
	if err := CompleteRollbackNotice(dataDir, notice.AttemptedVersion); err != nil {
		t.Fatalf("CompleteRollbackNotice: %v", err)
	}
	path, err := UpdateMarkerPath(dataDir, notice.AttemptedVersion, "rolled_back.processing")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("claimed notice still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(path)); err != nil {
		t.Fatalf("notice directory disappeared: %v", err)
	}
}

func TestRollbackNoticeRejectsUntrustedReason(t *testing.T) {
	err := WriteRollbackNotice(t.TempDir(), RollbackNotice{
		PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4",
		FailureStage: "readiness", Reason: "/etc/secret.yml",
	})
	if err == nil {
		t.Fatal("WriteRollbackNotice accepted a reason that could disclose a path")
	}
}
