//go:build !windows

package service

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestChownTreeResolvesDeclaredRootSymlink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("test requires Unix root ownership changes")
	}
	base := t.TempDir()
	target := filepath.Join(base, "external")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(target, "owned")
	if err := os.WriteFile(file, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(target, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(file, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "app-data")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	identity := Identity{UID: os.Geteuid(), GID: os.Getegid()}
	if err := ChownTree([]string{link}, identity); err != nil {
		t.Fatalf("ChownTree: %v", err)
	}
	for _, path := range []string{target, file} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		owner := info.Sys().(*syscall.Stat_t)
		if int(owner.Uid) != identity.UID || int(owner.Gid) != identity.GID {
			t.Errorf("%s owner = %d:%d, want %d:%d", path, owner.Uid, owner.Gid, identity.UID, identity.GID)
		}
	}
}
