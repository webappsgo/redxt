//go:build !windows

package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRepairAllPermissionsPrivateNestedLinkAndBackup(t *testing.T) {
	oldElevated := startedElevated
	startedElevated = false
	t.Cleanup(func() { startedElevated = oldElevated })
	base := t.TempDir()
	config := filepath.Join(base, "config")
	data := filepath.Join(base, "data")
	backup := filepath.Join(data, "backup")
	assets := filepath.Join(data, "assets")
	secretDir := filepath.Join(config, "server.d")
	for _, dir := range []string{config, data, backup, assets, secretDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(config, "server.yml")
	if err := os.WriteFile(secret, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	backupFile := filepath.Join(backup, "archive")
	if err := os.WriteFile(backupFile, []byte("archive"), 0o644); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(base, "external")
	if err := os.Mkdir(external, 0o755); err != nil {
		t.Fatal(err)
	}
	linkTarget := filepath.Join(external, "linked")
	if err := os.Mkdir(linkTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkTarget, filepath.Join(assets, "nested-link")); err != nil {
		t.Fatal(err)
	}
	p := Paths{Config: config, ConfigFile: secret, Data: data, Backup: backup}
	if err := RepairAllPermissions(p, PermissionRepairOptions{}); err != nil {
		t.Fatal(err)
	}
	assertMode(t, config, 0o700)
	assertMode(t, secret, 0o600)
	assertMode(t, secretDir, 0o700)
	assertMode(t, assets, 0o700)
	assertMode(t, backup, 0o700)
	assertMode(t, backupFile, 0o644)
	assertMode(t, linkTarget, 0o755)
}

func TestRepairAllPermissionsAuditFileAndRotations(t *testing.T) {
	for _, test := range []struct {
		name     string
		group    bool
		fileMode os.FileMode
		dirMode  os.FileMode
	}{
		{name: "private", fileMode: 0o600, dirMode: 0o755},
		{name: "group readable", group: true, fileMode: 0o640, dirMode: os.ModeSetgid | 0o750},
	} {
		t.Run(test.name, func(t *testing.T) {
			oldElevated := startedElevated
			startedElevated = true
			t.Cleanup(func() { startedElevated = oldElevated })
			logs := filepath.Join(t.TempDir(), "logs")
			if err := os.Mkdir(logs, 0o755); err != nil {
				t.Fatal(err)
			}
			paths := []string{
				filepath.Join(logs, "audit.log"),
				filepath.Join(logs, "audit.20260101-000000.log"),
				filepath.Join(logs, "audit.20260101-000001.log.gz"),
				filepath.Join(logs, "audit.notes.log"),
				filepath.Join(logs, "server.log"),
			}
			for _, path := range paths {
				if err := os.WriteFile(path, []byte("entry\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := RepairAllPermissions(Paths{Logs: logs}, PermissionRepairOptions{
				AuditGroupEnabled: test.group,
				AuditFilename:     filepath.Join(logs, "audit.log"),
			}); err != nil {
				t.Fatal(err)
			}
			assertMode(t, logs, test.dirMode.Perm())
			info, err := os.Stat(logs)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode() & os.ModeSetgid; (got != 0) != test.group {
				t.Errorf("log directory setgid = %t, want %t", got != 0, test.group)
			}
			for index, path := range paths {
				want := test.fileMode
				if index >= 3 {
					want = 0o644
				}
				assertMode(t, path, want)
			}
		})
	}
}

func TestEnsureAllCreatesDeclaredPrivateDirectories(t *testing.T) {
	oldElevated := startedElevated
	startedElevated = true
	t.Cleanup(func() { startedElevated = oldElevated })
	root := t.TempDir()
	config := filepath.Join(root, "config")
	data := filepath.Join(root, "data")
	p := Paths{
		Config: config, ConfigFile: filepath.Join(config, "server.yml"),
		Data: data, Cache: filepath.Join(root, "cache"), Logs: filepath.Join(root, "logs"),
		Backup: filepath.Join(root, "backup"), DB: filepath.Join(root, "db"),
		SSL: filepath.Join(config, "ssl"), Security: filepath.Join(data, "security"),
	}
	if err := EnsureAll(p); err != nil {
		t.Fatalf("EnsureAll: %v", err)
	}
	for _, dir := range []string{
		filepath.Join(config, "server.d"), filepath.Join(config, "tor"),
		filepath.Join(config, "i2p"), filepath.Join(data, "assets"),
		filepath.Join(data, "security"), filepath.Join(data, "tor", "site"),
		filepath.Join(data, "i2p", "site"), p.SSL,
	} {
		assertMode(t, dir, 0o700)
	}
}

func TestRepairAllPermissionsFollowsDeclaredRootSymlink(t *testing.T) {
	oldElevated := startedElevated
	startedElevated = true
	t.Cleanup(func() { startedElevated = oldElevated })
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "config")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := RepairAllPermissions(Paths{Config: link}, PermissionRepairOptions{}); err != nil {
		t.Fatal(err)
	}
	assertMode(t, target, 0o755)
}

func TestRepairAllPermissionsResolvesDanglingDeclaredSymlink(t *testing.T) {
	oldElevated := startedElevated
	startedElevated = false
	t.Cleanup(func() { startedElevated = oldElevated })
	base := t.TempDir()
	target := filepath.Join(base, "missing-target")
	link := filepath.Join(base, "config")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := RepairAllPermissions(Paths{Config: link}, PermissionRepairOptions{}); err != nil {
		t.Fatal(err)
	}
	assertMode(t, target, 0o700)
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s mode = %04o, want %04o", path, got, want)
	}
}
