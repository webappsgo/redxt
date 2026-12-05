package backup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestNewServerRestoreStoresOnlySetupTokenHash(t *testing.T) {
	source := newTestPaths(t)
	svc := &Service{Project: "redxt", Paths: source}
	created, err := svc.CreateManual(CreateOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	target := newTestPaths(t)
	target.DB = t.TempDir()
	restore := &Service{Project: "redxt", Paths: target}
	result, err := restore.Restore(RestoreOptions{
		BackupPath: created.Path,
		Auth:       RestoreAuthContext{DatabaseEmpty: true},
	})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if result.SetupToken == "" {
		t.Fatal("new-server restore returned no setup token")
	}

	db, err := database.OpenServer(config.Database{}, target.DB)
	if err != nil {
		t.Fatalf("open restored server database: %v", err)
	}
	defer func() { _ = db.Close() }()
	stored, _, _, err := database.GetSecret(t.Context(), db, security.SecretSetupToken)
	if err != nil {
		t.Fatalf("read restored setup token hash: %v", err)
	}
	if stored != security.HashToken(result.SetupToken) {
		t.Fatal("restored setup token was not stored as its SHA-256 hash")
	}
	if stored == result.SetupToken {
		t.Fatal("restored setup token was stored in plaintext")
	}
}

func TestEncryptedRestoreRequiresSeparateScheduledBackupPassword(t *testing.T) {
	source := newTestPaths(t)
	service := &Service{Project: "redxt", Paths: source}
	created, err := service.CreateManual(CreateOptions{Password: "archive-secret", CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	target := newTestPaths(t)
	serverConfigPath := filepath.Join(target.Config, "server.yml")
	before, err := os.ReadFile(serverConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	restore := &Service{Project: "redxt", Paths: target}
	_, err = restore.Restore(RestoreOptions{
		BackupPath: created.Path,
		Password:   "archive-secret",
		Auth:       RestoreAuthContext{DatabaseEmpty: true},
	})
	if err == nil {
		t.Fatal("encrypted restore succeeded without a scheduled-backup password")
	}
	after, err := os.ReadFile(serverConfigPath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("restore changed the target before password validation: %q (err %v)", after, err)
	}
}
