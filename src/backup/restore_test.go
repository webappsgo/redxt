package backup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestManifestSQLiteSourceAndLegacyDetection(t *testing.T) {
	tests := []struct {
		name     string
		manifest Manifest
		want     bool
	}{
		{name: "explicit sqlite", manifest: Manifest{SourceDriver: "sqlite"}, want: true},
		{name: "explicit remote wins over contents", manifest: Manifest{SourceDriver: "postgres", Contents: []string{"server.db", "users.db"}}},
		{name: "legacy sqlite pair", manifest: Manifest{Contents: []string{"server.db", "users.db"}}, want: true},
		{name: "legacy incomplete pair", manifest: Manifest{Contents: []string{"server.db"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := manifestHasSQLiteSource(test.manifest); got != test.want {
				t.Fatalf("manifestHasSQLiteSource() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestNewServerRestoreStoresOnlySetupTokenHash(t *testing.T) {
	source := newTestPaths(t)
	svc := newTestBackupService(source)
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
	stored, _, _, err := database.GetSecret(t.Context(), db, security.SecretRestoreReauthToken)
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
	service := newTestBackupService(source)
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
