//go:build !windows

package update

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRollbackNoticeCanBeOwnedByServiceUser(t *testing.T) {
	dataDir := t.TempDir()
	notice := RollbackNotice{
		PreviousVersion: "v1.2.3", AttemptedVersion: "v1.2.4",
		FailureStage: "readiness", Reason: "candidate_did_not_reach_readiness",
	}
	if err := WriteRollbackNoticeForOwner(dataDir, notice, os.Geteuid(), os.Getegid()); err != nil {
		t.Fatalf("WriteRollbackNoticeForOwner: %v", err)
	}
	path := filepath.Join(dataDir, "update", "v1.2.4.rolled_back")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat rollback notice: %v", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || int(stat.Gid) != os.Getegid() {
		t.Fatalf("rollback notice owner = %#v, want uid=%d gid=%d", info.Sys(), os.Geteuid(), os.Getegid())
	}
	claimed, err := ClaimRollbackNotice(dataDir)
	if err != nil || claimed == nil || *claimed != notice {
		t.Fatalf("ClaimRollbackNotice() = %#v, %v; want %#v, nil", claimed, err, notice)
	}
}
