package startup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/webappsgo/redxt/src/cli"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
)

func TestMaintenanceSecurityExportWritesEncryptedReportWithPrivatePermissions(t *testing.T) {
	root := t.TempDir()
	resolved := paths.ResolveWith(paths.Overrides{
		Config: filepath.Join(root, "config"),
		Data:   filepath.Join(root, "data"),
		Logs:   filepath.Join(root, "logs"),
	})
	if err := paths.EnsureAll(resolved); err != nil {
		t.Fatalf("EnsureAll() = %v", err)
	}
	db, err := database.OpenServer(config.DefaultConfig().Server.Database, resolved.DB)
	if err != nil {
		t.Fatalf("OpenServer() setup = %v", err)
	}
	if err := database.EnsureServerSchema(context.Background(), db); err != nil {
		_ = db.Close()
		t.Fatalf("EnsureServerSchema() setup = %v", err)
	}
	const trackingID = "sec_cli_export"
	const encryptedBody = "-----BEGIN PGP MESSAGE-----\nopaque encrypted report\n-----END PGP MESSAGE-----"
	if _, err := database.ExecContext(context.Background(), db, database.TimeoutWrite,
		`INSERT INTO security_reports (tracking_id, id_window, severity, component, body_enc, body_alg, token_hash) VALUES (?, 1, 'low', 'test', ?, 'pgp', 'hash')`,
		trackingID, encryptedBody); err != nil {
		_ = db.Close()
		t.Fatalf("insert encrypted report: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close setup database: %v", err)
	}

	outputPath := filepath.Join(root, "export.asc")
	var stdout, stderr bytes.Buffer
	code := maintenanceSecurity(context.Background(), &cli.Options{
		MaintenanceArgs: []string{"export", trackingID, "--output", outputPath},
	}, resolved, IO{Out: &stdout, Err: &stderr})
	if code != ExitOK {
		t.Fatalf("maintenanceSecurity() = %d, stderr = %q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty for file export", stdout.String())
	}
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read exported report: %v", err)
	}
	if string(data) != encryptedBody {
		t.Fatalf("exported report = %q, want encrypted body unchanged", data)
	}
	info, err := os.Stat(outputPath)
	if err != nil {
		t.Fatalf("stat exported report: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("export permissions = %04o, want 0600", got)
	}
}

func TestMaintenanceSecurityExportRejectsMissingReportWithoutOutput(t *testing.T) {
	root := t.TempDir()
	resolved := paths.ResolveWith(paths.Overrides{
		Config: filepath.Join(root, "config"),
		Data:   filepath.Join(root, "data"),
		Logs:   filepath.Join(root, "logs"),
	})
	outputPath := filepath.Join(root, "missing.asc")
	var stdout, stderr bytes.Buffer
	code := maintenanceSecurity(context.Background(), &cli.Options{
		MaintenanceArgs: []string{"export", "sec_missing", "--output", outputPath},
	}, resolved, IO{Out: &stdout, Err: &stderr})
	if code != ExitFailure {
		t.Fatalf("maintenanceSecurity() = %d, want %d; stderr = %q", code, ExitFailure, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty on failure", stdout.String())
	}
	if _, err := os.Stat(outputPath); !os.IsNotExist(err) {
		t.Fatalf("failed export output stat error = %v, want not-exist", err)
	}
}

func TestMaintenancePGPRejectsUnsupportedExportTarget(t *testing.T) {
	resolved := paths.ResolveWith(paths.Overrides{
		Config: filepath.Join(t.TempDir(), "config"),
	})
	var stdout, stderr bytes.Buffer
	code := maintenancePGP(context.Background(), &cli.Options{
		MaintenanceArgs: []string{"export", "public"},
	}, resolved, IO{Out: &stdout, Err: &stderr})
	if code != ExitUsage {
		t.Fatalf("maintenancePGP() = %d, want %d; stderr = %q", code, ExitUsage, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty for invalid command", stdout.String())
	}
	if _, err := os.Stat(resolved.ConfigFile); !os.IsNotExist(err) {
		t.Fatalf("invalid PGP command created configuration: stat error = %v", err)
	}
}
