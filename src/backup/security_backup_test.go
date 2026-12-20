package backup

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestSecurityKeyFilesAreIncludedAndRestored(t *testing.T) {
	source := newTestPaths(t)
	securityDir := filepath.Join(source.Config, "security")
	if err := os.MkdirAll(securityDir, 0o700); err != nil {
		t.Fatal(err)
	}
	want := map[string][]byte{
		"security/pgp.pub.asc":      []byte("public key"),
		"security/pgp.priv.asc.enc": []byte("encrypted private key"),
		"security/keyservers.state": []byte("{}\n"),
	}
	for name, data := range want {
		if err := os.WriteFile(filepath.Join(source.Config, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var sourceLock sync.Mutex
	sourceService := newTestBackupService(source)
	sourceService.SecurityLock = &sourceLock
	created, err := sourceService.CreateManual(CreateOptions{CreatedBy: "test"})
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	target := newTestPaths(t)
	target.DB = t.TempDir()
	var targetLock sync.Mutex
	called := false
	restoreService := &Service{
		Project:      "redxt",
		Paths:        target,
		SecurityLock: &targetLock,
		AfterRestore: func(context.Context) error { called = true; return nil },
	}
	if _, err := restoreService.Restore(RestoreOptions{BackupPath: created.Path, Auth: RestoreAuthContext{DatabaseEmpty: true}}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !called {
		t.Fatal("restore hook was not called")
	}
	for name, contents := range want {
		actual, err := os.ReadFile(filepath.Join(target.Config, name))
		if err != nil {
			t.Fatalf("read restored %s: %v", name, err)
		}
		if string(actual) != string(contents) {
			t.Errorf("restored %s = %q, want %q", name, actual, contents)
		}
		info, err := os.Stat(filepath.Join(target.Config, name))
		if err != nil {
			t.Fatalf("stat restored %s: %v", name, err)
		}
		wantMode := os.FileMode(0o600)
		if name == "security/pgp.pub.asc" {
			wantMode = 0o644
		}
		if info.Mode().Perm() != wantMode {
			t.Errorf("restored %s mode = %o, want %o", name, info.Mode().Perm(), wantMode)
		}
	}
}
