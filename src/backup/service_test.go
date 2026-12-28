package backup

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"gopkg.in/yaml.v3"
)

func testDiskUsage(string) (uint64, uint64, error) { return 1_000_000, 1_000_000, nil }

func TestCreateManualVerifyRestoreUnencrypted(t *testing.T) {
	p := newTestPaths(t)
	if err := os.WriteFile(filepath.Join(p.Config, "secrets.yml"), []byte("server:\n  token: operator-backup-token\n  security:\n    encryption_key: keep-this-secret\n"), 0o600); err != nil {
		t.Fatalf("write backup secrets: %v", err)
	}
	svc := newTestBackupService(p)

	res, err := svc.CreateManual(CreateOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	if res.Encrypted {
		t.Fatalf("expected unencrypted result")
	}
	if _, err := os.Stat(res.Path); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}

	report, err := Verify(res.Path, "")
	if err != nil {
		t.Fatalf("Verify: %v (failed check %s)", err, report.FailedCheck)
	}
	if report.Manifest.Type != "full" || report.Manifest.SnapshotAt.IsZero() {
		t.Fatalf("manifest snapshot metadata = type %q at %s", report.Manifest.Type, report.Manifest.SnapshotAt)
	}
	if report.Manifest.SourceDriver != database.DriverSQLite {
		t.Fatalf("manifest source driver = %q, want %q", report.Manifest.SourceDriver, database.DriverSQLite)
	}
	if len(report.Manifest.Files) == 0 || report.Manifest.SHA256 == "" {
		t.Fatalf("manifest is missing file metadata or archive SHA-256: %+v", report.Manifest)
	}
	archive, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatalf("read backup archive: %v", err)
	}
	_, backupEntries, err := extractArchive(archive, t.TempDir())
	if err != nil {
		t.Fatalf("extract backup for secret assertions: %v", err)
	}
	var backedUpSecrets []byte
	for _, entry := range backupEntries {
		if entry.Name == "secrets.yml" {
			backedUpSecrets = entry.Data
		}
	}
	backedUpToken, err := operatorTokenFromYAML(backedUpSecrets)
	if err != nil || backedUpToken != "" {
		t.Fatalf("backup operator token = %q, err %v; want blank", backedUpToken, err)
	}
	if !strings.Contains(string(backedUpSecrets), "keep-this-secret") {
		t.Fatal("backup omitted a non-operator secret")
	}

	restoreDir := t.TempDir()
	restoreP := p
	restoreP.Config = filepath.Join(restoreDir, "config")
	restoreP.ConfigFile = filepath.Join(restoreP.Config, "server.yml")
	restoreP.DB = filepath.Join(restoreDir, "db")
	restoreP.SSL = filepath.Join(restoreDir, "ssl")
	restoreP.Data = filepath.Join(restoreDir, "data")
	if err := os.MkdirAll(restoreP.Config, 0o700); err != nil {
		t.Fatalf("create restore config directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(restoreP.Config, "secrets.yml"), []byte("server:\n  token: target-operator-token\n"), 0o600); err != nil {
		t.Fatalf("write target secrets: %v", err)
	}
	restoreSvc := &Service{Project: "redxt", Paths: restoreP}

	result, err := restoreSvc.Restore(RestoreOptions{
		BackupPath: res.Path,
		Auth:       RestoreAuthContext{DatabaseEmpty: true},
		RestoredBy: "tester",
	})
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !result.NewServer {
		t.Fatalf("expected NewServer true for DatabaseEmpty restore")
	}
	if result.OperatorToken != "" {
		t.Fatal("restore disclosed a token that should have been preserved from the target")
	}
	restoredSecrets, err := os.ReadFile(filepath.Join(restoreP.Config, "secrets.yml"))
	if err != nil {
		t.Fatalf("restored secrets.yml missing: %v", err)
	}
	operatorToken, err := operatorTokenFromYAML(restoredSecrets)
	if err != nil || operatorToken != "target-operator-token" {
		t.Fatalf("restored operator token = %q, err %v", operatorToken, err)
	}
	if mode := mustFileMode(t, filepath.Join(restoreP.Config, "secrets.yml")); mode != 0o600 {
		t.Fatalf("restored secrets.yml mode = %04o, want 0600", mode)
	}
	if result.SetupToken == "" {
		t.Fatalf("expected a setup token on new-server restore")
	}
	got, err := os.ReadFile(restoreP.ConfigFile)
	if err != nil {
		t.Fatalf("restored server.yml missing: %v", err)
	}
	if string(got) != "port: 8080\n" {
		t.Fatalf("restored server.yml content = %q", got)
	}
}

func TestRemoteDatabaseBackupExportsLiveSecretsAndCanonicalDriver(t *testing.T) {
	p := newTestPaths(t)
	remote, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if err := database.EnsureServerSchema(t.Context(), remote); err != nil {
		t.Fatal(err)
	}
	value := "c2VydmVyLWxpdmUtc2VjcmV0"
	if _, err := remote.Exec(`INSERT INTO app_secrets (name, version, value, created_at)
		VALUES ('installation_secret', 1, ?, ?)`, value, database.FormatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}

	svc := newTestBackupService(p)
	svc.DatabaseConfig.Type = "mariadb"
	svc.AppSecretsDB = remote
	result, err := svc.CreateManual(CreateOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	report, err := Verify(result.Path, "")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if report.Manifest.SourceDriver != database.DriverMySQL {
		t.Fatalf("manifest source_driver = %q, want %q", report.Manifest.SourceDriver, database.DriverMySQL)
	}
	archive, err := os.ReadFile(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	_, entries, err := extractArchive(archive, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name != appSecretsFile {
			continue
		}
		rows, err := validateAppSecrets(entry.Data)
		if err != nil {
			t.Fatalf("validate archived app secrets: %v", err)
		}
		if len(rows) != 1 || rows[0].Value != value {
			t.Fatalf("archived app secrets = %+v, want the live remote secret", rows)
		}
		return
	}
	t.Fatal("archive omitted app_secrets.json")
}

func TestRemoteDatabaseBackupRequiresLiveSecretsDatabase(t *testing.T) {
	svc := newTestBackupService(newTestPaths(t))
	svc.DatabaseConfig.Type = database.DriverPostgres
	if _, err := svc.CreateManual(CreateOptions{CreatedBy: "tester"}); err == nil || !strings.Contains(err.Error(), "live postgres database is required") {
		t.Fatalf("CreateManual error = %v, want missing live database error", err)
	}
}

func TestRemoteIncrementalManifestUsesCanonicalDriver(t *testing.T) {
	p := newTestPaths(t)
	remote, err := database.OpenServer(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	if err := database.EnsureServerSchema(t.Context(), remote); err != nil {
		t.Fatal(err)
	}
	svc := newTestBackupService(p)
	svc.DatabaseConfig.Type = "mariadb"
	svc.AppSecretsDB = remote
	svc.DiskUsage = func(string) (uint64, uint64, error) { return 1 << 40, 1 << 39, nil }
	now := time.Date(2025, time.January, 2, 12, 0, 0, 0, time.UTC)
	svc.Now = func() time.Time { return now }
	first, err := svc.RunDaily(RunOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("first RunDaily: %v", err)
	}
	if first.Full == nil {
		t.Fatal("first RunDaily did not create a full backup")
	}
	now = now.Add(24 * time.Hour)
	second, err := svc.RunDaily(RunOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("second RunDaily: %v", err)
	}
	if second.DailyIncremental == nil {
		t.Fatal("second RunDaily did not create a daily incremental")
	}
	report, err := Verify(second.DailyIncremental.Path, "")
	if err != nil {
		t.Fatalf("Verify incremental: %v", err)
	}
	if report.Manifest.SourceDriver != database.DriverMySQL {
		t.Fatalf("incremental source_driver = %q, want %q", report.Manifest.SourceDriver, database.DriverMySQL)
	}
}

func TestCreateManualEncryptedRoundTrip(t *testing.T) {
	p := newTestPaths(t)
	svc := newTestBackupService(p)

	res, err := svc.CreateManual(CreateOptions{Password: "correct-horse", CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	if !res.Encrypted {
		t.Fatalf("expected encrypted result")
	}

	if _, err := Verify(res.Path, "correct-horse"); err != nil {
		t.Fatalf("Verify with correct password: %v", err)
	}
}

func TestVerifyWrongPasswordFails(t *testing.T) {
	p := newTestPaths(t)
	svc := newTestBackupService(p)

	res, err := svc.CreateManual(CreateOptions{Password: "correct-horse", CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	report, err := Verify(res.Path, "wrong-password")
	if err == nil {
		t.Fatalf("expected an error for wrong password")
	}
	if report.FailedCheck != "decrypt_test" {
		t.Fatalf("FailedCheck = %q, want decrypt_test", report.FailedCheck)
	}
}

func TestCreateManualComplianceWithoutPasswordBlocked(t *testing.T) {
	p := newTestPaths(t)
	svc := &Service{
		Project: "redxt",
		Paths:   p,
		Config:  config.Backup{Compliance: config.BackupCompliance{Enabled: true}},
	}

	_, err := svc.CreateManual(CreateOptions{CreatedBy: "tester"})
	if err != ErrComplianceNoPassword {
		t.Fatalf("err = %v, want ErrComplianceNoPassword", err)
	}
	entries, err := os.ReadDir(p.Backup)
	if err != nil {
		t.Fatalf("read backup dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no backup file to be written, found %d", len(entries))
	}
}

func TestVerifyChecksumMismatchDetected(t *testing.T) {
	p := newTestPaths(t)
	svc := newTestBackupService(p)

	res, err := svc.CreateManual(CreateOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	raw, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	tmpDir := t.TempDir()
	_, entries, err := extractArchive(raw, tmpDir)
	if err != nil {
		t.Fatalf("extractArchive: %v", err)
	}
	manifest, err := parseManifest(mustReadManifest(t, raw))
	if err != nil {
		t.Fatalf("parseManifest: %v", err)
	}
	manifest.Checksum = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	badManifest, err := marshalManifest(manifest)
	if err != nil {
		t.Fatalf("marshalManifest: %v", err)
	}
	tampered, err := buildArchive(entries, badManifest)
	if err != nil {
		t.Fatalf("buildArchive: %v", err)
	}
	if err := os.WriteFile(res.Path, tampered, 0o640); err != nil {
		t.Fatalf("write tampered archive: %v", err)
	}

	report, err := Verify(res.Path, "")
	if err == nil {
		t.Fatalf("expected checksum mismatch error")
	}
	if report.FailedCheck != "checksum_valid" {
		t.Fatalf("FailedCheck = %q, want checksum_valid", report.FailedCheck)
	}
}

// mustReadManifest re-extracts manifest.json from a known-good archive so
// TestVerifyChecksumMismatchDetected can build a tampered manifest from it.
func mustReadManifest(t *testing.T, archive []byte) []byte {
	t.Helper()
	manifestJSON, _, err := extractArchive(archive, t.TempDir())
	if err != nil {
		t.Fatalf("extractArchive: %v", err)
	}
	return manifestJSON
}

func TestRunDailyProducesFullAndDailyFiles(t *testing.T) {
	p := newTestPaths(t)
	themeDir := filepath.Join(p.Config, "theme")
	if err := os.MkdirAll(themeDir, 0o750); err != nil {
		t.Fatalf("create theme directory: %v", err)
	}
	oldThemePath := filepath.Join(themeDir, "old.css")
	if err := os.WriteFile(oldThemePath, []byte("old theme"), 0o640); err != nil {
		t.Fatalf("create old theme: %v", err)
	}
	now := time.Date(2025, time.January, 2, 2, 0, 0, 0, time.UTC)
	svc := &Service{Project: "redxt", Paths: p, Now: func() time.Time { return now }, DiskUsage: testDiskUsage}

	first, err := svc.RunDaily(RunOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("RunDaily: %v", err)
	}
	if first.Full == nil || first.DailyIncremental != nil {
		t.Fatalf("first run must create only a full backup, got %+v", first)
	}
	if !first.RetentionApplied {
		t.Fatalf("expected RetentionApplied after the first full backup verifies")
	}

	if err := os.WriteFile(p.ConfigFile, []byte("port: 9090\n"), 0o640); err != nil {
		t.Fatalf("change configuration: %v", err)
	}
	if err := os.Remove(oldThemePath); err != nil {
		t.Fatalf("remove old theme: %v", err)
	}
	newThemePath := filepath.Join(themeDir, "new.css")
	if err := os.WriteFile(newThemePath, []byte("new theme"), 0o640); err != nil {
		t.Fatalf("create new theme: %v", err)
	}
	db, err := sql.Open(database.DriverSQLite, dbPath(p, database.ServerDBFile))
	if err != nil {
		t.Fatalf("open server database: %v", err)
	}
	if _, err := db.Exec("INSERT INTO t (v) VALUES (?)", "incremental database state"); err != nil {
		_ = db.Close()
		t.Fatalf("update server database: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close server database: %v", err)
	}
	now = now.Add(24 * time.Hour)
	second, err := svc.RunDaily(RunOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("second RunDaily: %v", err)
	}
	if second.Full == nil || second.DailyIncremental == nil {
		t.Fatalf("expected full and incremental after first run, got %+v", second)
	}
	if _, err := os.Stat(first.Full.Path); err != nil {
		t.Fatalf("retention removed the incremental's base full: %v", err)
	}
	report, err := Verify(second.DailyIncremental.Path, "")
	if err != nil {
		t.Fatalf("verify daily incremental: %v (%s)", err, report.FailedCheck)
	}
	if report.Manifest.Type != "incremental" || report.Manifest.BaseBackup != first.Full.Filename {
		t.Fatalf("incremental metadata = type %q base %q, want base %q", report.Manifest.Type, report.Manifest.BaseBackup, first.Full.Filename)
	}
	if len(report.Manifest.Deleted) != 1 || report.Manifest.Deleted[0] != "theme/old.css" {
		t.Fatalf("incremental deleted paths = %v, want [theme/old.css]", report.Manifest.Deleted)
	}

	restoreDir := t.TempDir()
	restorePaths := p
	restorePaths.Config = filepath.Join(restoreDir, "config")
	restorePaths.ConfigFile = filepath.Join(restorePaths.Config, "server.yml")
	restorePaths.DB = filepath.Join(restoreDir, "db")
	restorePaths.SSL = filepath.Join(restoreDir, "ssl")
	restorePaths.Data = filepath.Join(restoreDir, "data")
	restoreSvc := &Service{Project: "redxt", Paths: restorePaths}
	restoreResult, err := restoreSvc.Restore(RestoreOptions{
		BackupPath: second.DailyIncremental.Path,
		Auth:       RestoreAuthContext{DatabaseEmpty: true},
		RestoredBy: "tester",
	})
	if err != nil {
		t.Fatalf("restore incremental: %v", err)
	}
	if restoreResult.OperatorToken == "" {
		t.Fatal("restore did not return a newly generated operator token")
	}
	restoredSecrets, err := os.ReadFile(filepath.Join(restorePaths.Config, "secrets.yml"))
	if err != nil {
		t.Fatalf("read generated restore secrets: %v", err)
	}
	generatedToken, err := operatorTokenFromYAML(restoredSecrets)
	if err != nil || generatedToken != restoreResult.OperatorToken {
		t.Fatalf("generated operator token = %q, result %q, err %v", generatedToken, restoreResult.OperatorToken, err)
	}
	got, err := os.ReadFile(restorePaths.ConfigFile)
	if err != nil {
		t.Fatalf("read incrementally restored config: %v", err)
	}
	if string(got) != "port: 9090\n" {
		t.Fatalf("incrementally restored config = %q, want updated value", got)
	}
	got, err = os.ReadFile(filepath.Join(restorePaths.Config, "theme", "new.css"))
	if err != nil {
		t.Fatalf("read incrementally restored theme: %v", err)
	}
	if string(got) != "new theme" {
		t.Fatalf("incrementally restored theme = %q, want new theme", got)
	}
	if _, err := os.Stat(filepath.Join(restorePaths.Config, "theme", "old.css")); !os.IsNotExist(err) {
		t.Fatalf("deleted theme still exists after incremental restore: %v", err)
	}
	restoredDB, err := sql.Open(database.DriverSQLite, dbPath(restorePaths, database.ServerDBFile))
	if err != nil {
		t.Fatalf("open incrementally restored server database: %v", err)
	}
	var databaseState string
	if err := restoredDB.QueryRow("SELECT v FROM t WHERE v = ?", "incremental database state").Scan(&databaseState); err != nil {
		t.Fatalf("read incrementally restored database state: %v", err)
	}
	if err := restoredDB.Close(); err != nil {
		t.Fatalf("close incrementally restored server database: %v", err)
	}
	base, err := os.OpenFile(first.Full.Path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open incremental base for corruption test: %v", err)
	}
	if _, err := base.Write([]byte("tamper")); err != nil {
		_ = base.Close()
		t.Fatalf("tamper with incremental base: %v", err)
	}
	if err := base.Close(); err != nil {
		t.Fatalf("close tampered incremental base: %v", err)
	}
	if report, err := Verify(second.DailyIncremental.Path, ""); err == nil || report.FailedCheck != "incremental_base" {
		t.Fatalf("Verify corrupted base = report %+v, err %v; want incremental_base failure", report, err)
	}
}

func TestCheckDiskSpaceAbortsWhenRecentBackupTooLarge(t *testing.T) {
	p := newTestPaths(t)
	svc := newTestBackupService(p)

	ok, _, _, err := svc.checkDiskSpace(1 << 62)
	if err != nil {
		t.Fatalf("checkDiskSpace: %v", err)
	}
	if ok {
		t.Fatalf("expected checkDiskSpace to report not-ok for an implausibly large recent-backup size")
	}
}

func TestRunHourlyCreatesIncrementalAgainstNewestFull(t *testing.T) {
	p := newTestPaths(t)
	now := time.Date(2025, time.January, 2, 2, 0, 0, 0, time.UTC)
	svc := &Service{Project: "redxt", Paths: p, Now: func() time.Time { return now }, DiskUsage: testDiskUsage}
	full, err := svc.CreateManual(CreateOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	if err := os.WriteFile(p.ConfigFile, []byte("port: 9090\n"), 0o640); err != nil {
		t.Fatalf("change configuration: %v", err)
	}
	now = now.Add(time.Hour)
	hourly, err := svc.RunHourly(RunOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("RunHourly: %v", err)
	}
	report, err := Verify(hourly.Path, "")
	if err != nil {
		t.Fatalf("verify hourly incremental: %v (%s)", err, report.FailedCheck)
	}
	if report.Manifest.Type != "incremental" || report.Manifest.BaseBackup != full.Filename {
		t.Fatalf("hourly metadata = type %q base %q, want base %q", report.Manifest.Type, report.Manifest.BaseBackup, full.Filename)
	}
}

func TestRunDailyPasswordChangeSkipsIncrementalUntilNewBaseExists(t *testing.T) {
	p := newTestPaths(t)
	now := time.Date(2025, time.January, 2, 2, 0, 0, 0, time.UTC)
	svc := &Service{Project: "redxt", Paths: p, Now: func() time.Time { return now }, DiskUsage: testDiskUsage}
	first, err := svc.RunDaily(RunOptions{Password: "original-password", CreatedBy: "tester"})
	if err != nil || first.Full == nil || first.DailyIncremental != nil {
		t.Fatalf("first encrypted run = result %+v, err %v", first, err)
	}
	now = now.Add(24 * time.Hour)
	second, err := svc.RunDaily(RunOptions{Password: "original-password", CreatedBy: "tester"})
	if err != nil || second.Full == nil || second.DailyIncremental == nil {
		t.Fatalf("second encrypted run = result %+v, err %v", second, err)
	}

	now = now.Add(24 * time.Hour)
	changed, err := svc.RunDaily(RunOptions{Password: "replacement-password", CreatedBy: "tester"})
	if err != nil || changed.Full == nil || changed.DailyIncremental != nil {
		t.Fatalf("password-change run = result %+v, err %v", changed, err)
	}
	if _, err := Verify(changed.Full.Path, "replacement-password"); err != nil {
		t.Fatalf("verify full after password change: %v", err)
	}
	if _, err := os.Stat(first.Full.Path); err != nil {
		t.Fatalf("password change removed old incremental base: %v", err)
	}

	now = now.Add(24 * time.Hour)
	current, err := svc.RunDaily(RunOptions{Password: "replacement-password", CreatedBy: "tester"})
	if err != nil || current.Full == nil || current.DailyIncremental == nil {
		t.Fatalf("post-change run = result %+v, err %v", current, err)
	}
	if _, err := Verify(current.DailyIncremental.Path, "replacement-password"); err != nil {
		t.Fatalf("verify post-change incremental: %v", err)
	}
	header, modern, err := parseEncryptionHeader(mustReadFile(t, current.DailyIncremental.Path))
	if err != nil || !modern || header.BaseBackup != changed.Full.Filename {
		t.Fatalf("post-change incremental header = %+v, modern %t, err %v", header, modern, err)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func mustFileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info.Mode().Perm()
}

func TestRunSetupClearsAdminCredentials(t *testing.T) {
	p := newTestPaths(t)
	admin := &fakeAdminRecovery{}
	svc := &Service{Project: "redxt", Paths: p, Admin: admin}

	token, err := svc.RunSetup(SetupAuthContext{IsRoot: true}, "operator")
	if err != nil {
		t.Fatalf("RunSetup: %v", err)
	}
	if token == "" {
		t.Fatalf("expected a non-empty setup token")
	}
	if !admin.cleared {
		t.Fatalf("expected ClearAdminCredentials to be called")
	}
}

func TestRunSetupDeniedWithoutAuthorization(t *testing.T) {
	p := newTestPaths(t)
	admin := &fakeAdminRecovery{}
	svc := &Service{Project: "redxt", Paths: p, Admin: admin}

	_, err := svc.RunSetup(SetupAuthContext{}, "operator")
	if err != ErrNotAuthorized {
		t.Fatalf("err = %v, want ErrNotAuthorized", err)
	}
	if admin.cleared {
		t.Fatalf("ClearAdminCredentials must not run when unauthorized")
	}
}

type fakeAdminRecovery struct {
	cleared bool
}

func (f *fakeAdminRecovery) ClearAdminCredentials() error {
	f.cleared = true
	return nil
}

func TestBackupIncludesReferencedTLSAndRelocatesExternalCertificate(t *testing.T) {
	p := newTestPaths(t)
	for name, content := range map[string]string{
		"db-ca.pem":     "database ca",
		"cache.crt":     "cache certificate",
		"cache.key":     "cache key",
		"syslog-ca.pem": "syslog ca",
		"syslog.crt":    "syslog certificate",
		"syslog.key":    "syslog key",
		"unused.pem":    "optional ssl tree only",
	} {
		if err := os.WriteFile(filepath.Join(p.SSL, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write SSL fixture %s: %v", name, err)
		}
	}
	externalDir := filepath.Dir(p.Config)
	externalCert := filepath.Join(externalDir, "manual-cert.pem")
	externalKey := filepath.Join(externalDir, "manual-key.pem")
	for path, content := range map[string]string{externalCert: "external cert", externalKey: "external key"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write external TLS fixture: %v", err)
		}
	}
	configYAML := "server:\n  ssl:\n    cert: " + externalCert + "\n    key: " + externalKey + "\n  database:\n    ssl_ca: db-ca.pem\n  cache:\n    tls_cert: cache.crt\n    tls_key: cache.key\nlog:\n  syslog:\n    enabled: true\n    transport: tls\n    address: logs.example.test\n    tls_ca_file: syslog-ca.pem\n    tls_client_cert_file: syslog.crt\n    tls_client_key_file: syslog.key\n"
	if err := os.WriteFile(p.ConfigFile, []byte(configYAML), 0o600); err != nil {
		t.Fatalf("write TLS config: %v", err)
	}

	svc := newTestBackupService(p)
	created, err := svc.CreateManual(CreateOptions{CreatedBy: "tester"})
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	archive := mustReadFile(t, created.Path)
	_, entries, err := extractArchive(archive, t.TempDir())
	if err != nil {
		t.Fatalf("extract archive: %v", err)
	}
	byName := make(map[string]fileEntry, len(entries))
	for _, entry := range entries {
		byName[entry.Name] = entry
	}
	for name, content := range map[string]string{
		"ssl/db-ca.pem":     "database ca",
		"ssl/cache.crt":     "cache certificate",
		"ssl/cache.key":     "cache key",
		"ssl/syslog-ca.pem": "syslog ca",
		"ssl/syslog.crt":    "syslog certificate",
		"ssl/syslog.key":    "syslog key",
		"ssl-external/cert": "external cert",
		"ssl-external/key":  "external key",
	} {
		if entry, ok := byName[name]; !ok || string(entry.Data) != content {
			t.Fatalf("archive entry %q = %q (present %t), want %q", name, entry.Data, ok, content)
		}
	}
	if _, included := byName["ssl/unused.pem"]; included {
		t.Fatal("backup included unrelated SSL files without --include-ssl")
	}

	restorePaths := newTestPaths(t)
	restore := &Service{Project: "redxt", Paths: restorePaths}
	if _, err := restore.Restore(RestoreOptions{BackupPath: created.Path, Auth: RestoreAuthContext{DatabaseEmpty: true}}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	var restored config.Config
	if err := yaml.Unmarshal(mustReadFile(t, restorePaths.ConfigFile), &restored); err != nil {
		t.Fatalf("parse restored config: %v", err)
	}
	if restored.Server.SSL.Cert != filepath.Join(restorePaths.SSL, "redxt-external-cert.pem") || restored.Server.SSL.Key != filepath.Join(restorePaths.SSL, "redxt-external-key.pem") {
		t.Fatalf("restored external TLS paths = (%q, %q)", restored.Server.SSL.Cert, restored.Server.SSL.Key)
	}
	if got := string(mustReadFile(t, restored.Server.SSL.Key)); got != "external key" {
		t.Fatalf("restored external key = %q", got)
	}
	if mode := mustFileMode(t, restored.Server.SSL.Key); mode != 0o600 {
		t.Fatalf("restored external key mode = %04o, want 0600", mode)
	}
	for name, want := range map[string]string{"syslog-ca.pem": "syslog ca", "syslog.crt": "syslog certificate", "syslog.key": "syslog key"} {
		path := filepath.Join(restorePaths.SSL, name)
		if got := string(mustReadFile(t, path)); got != want {
			t.Fatalf("restored syslog TLS file %s = %q, want %q", name, got, want)
		}
	}
	if mode := mustFileMode(t, filepath.Join(restorePaths.SSL, "syslog.key")); mode != 0o600 {
		t.Fatalf("restored syslog client key mode = %04o, want 0600", mode)
	}
}
