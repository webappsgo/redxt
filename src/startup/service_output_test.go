package startup

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/cli"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
)

func TestServiceCommandFailureNamesServerBinary(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := serviceCommand(&cli.Options{Service: "unknown"}, "redxt-test", IO{Out: &stdout, Err: &stderr})
	if code != ExitUsage {
		t.Fatalf("serviceCommand() = %d, want %d", code, ExitUsage)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if !strings.HasPrefix(stderr.String(), "redxt-test: service: unknown subcommand") {
		t.Fatalf("stderr = %q, want program-prefixed diagnostic", stderr.String())
	}
}

func TestMaintenanceConfigShowIsReadOnlyAndMasksOperationalEnvironment(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "config")
	t.Setenv("DATABASE_DIR", "/var/lib/redxt/sqlite")
	t.Setenv("DATA_DIR", "/var/lib/redxt/data")
	t.Setenv("DEBUG", "true")
	t.Setenv("PID_FILE", "/run/redxt.pid")
	opts := &cli.Options{Maintenance: "config", MaintenanceArgs: []string{"show"}, Config: configDir}
	var stdout, stderr bytes.Buffer
	code := maintenanceCommand(context.Background(), opts, "redxt-test", IO{Out: &stdout, Err: &stderr})
	if code != ExitOK {
		t.Fatalf("maintenanceCommand() = %d, stderr = %q", code, stderr.String())
	}
	output := stdout.String()
	if !strings.Contains(output, "environment.DATABASE_DIR = /var/lib/redxt/sqlite [environment variable DATABASE_DIR]") {
		t.Fatalf("config output is missing environment-only database directory: %q", output)
	}
	if !strings.Contains(output, "data.dir = /var/lib/redxt/data [environment variable DATA_DIR]") {
		t.Fatalf("config output does not show the effective DATA_DIR override: %q", output)
	}
	if !strings.Contains(output, "config.dir = "+configDir+" [command-line flag --config]") {
		t.Fatalf("config output does not show the config path flag source: %q", output)
	}
	for _, excluded := range []string{"DEBUG", "PID_FILE", "/run/redxt.pid"} {
		if strings.Contains(output, excluded) {
			t.Errorf("config output contains excluded operational value %q", excluded)
		}
	}
	if _, err := os.Stat(filepath.Join(configDir, "server.yml")); !os.IsNotExist(err) {
		t.Errorf("config show created server.yml: stat error = %v", err)
	}
}

func TestMaintenanceSchedulerViewsUseExistingDatabaseReadOnly(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	resolved := paths.ResolveWith(paths.Overrides{Config: configDir, Data: dataDir})
	db, err := database.OpenServer(config.DefaultConfig().Server.Database, resolved.DB)
	if err != nil {
		t.Fatalf("OpenServer() setup: %v", err)
	}
	if err := database.EnsureServerSchema(context.Background(), db); err != nil {
		_ = db.Close()
		t.Fatalf("EnsureServerSchema() setup: %v", err)
	}
	started := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	finished := started.Add(time.Second)
	if _, err := database.ExecContext(context.Background(), db, database.TimeoutWrite, `
		INSERT INTO scheduler_tasks (name, schedule, enabled, last_run_at, next_run_at)
		VALUES (?, ?, ?, ?, ?)`, "dns_secondary_sync", "@every 1m", 1, started, finished.Add(time.Minute)); err != nil {
		_ = db.Close()
		t.Fatalf("insert task: %v", err)
	}
	if _, err := database.ExecContext(context.Background(), db, database.TimeoutWrite, `
		INSERT INTO scheduler_history (task_name, node_id, status, message, duration_ms, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, "dns_secondary_sync", "node-a", "success", "completed", 1000, started, finished); err != nil {
		_ = db.Close()
		t.Fatalf("insert history: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		action []string
		want   []string
	}{
		{action: []string{"list"}, want: []string{"dns_secondary_sync", "success", "@every 1m", "1s"}},
		{action: []string{"show", "dns_secondary_sync"}, want: []string{"Name: dns_secondary_sync", "Refresh secondary DNS zones", "Status: success"}},
		{action: []string{"history", "dns_secondary_sync"}, want: []string{"STARTED", "success", "completed"}},
	} {
		t.Run(strings.Join(test.action, "_"), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := maintenanceScheduler(context.Background(), &cli.Options{MaintenanceArgs: test.action}, resolved, IO{Out: &stdout, Err: &stderr})
			if code != ExitOK {
				t.Fatalf("maintenanceScheduler() = %d, stderr = %q", code, stderr.String())
			}
			for _, expected := range test.want {
				if !strings.Contains(stdout.String(), expected) {
					t.Errorf("output missing %q: %s", expected, stdout.String())
				}
			}
		})
	}
	if _, err := os.Stat(resolved.ConfigFile); !os.IsNotExist(err) {
		t.Errorf("scheduler command created server.yml: stat error = %v", err)
	}
}

func TestMaintenanceCommandFailureNamesServerBinary(t *testing.T) {
	args := testArgs(t, "--maintenance", "unknown")
	opts, err := cli.Parse("redxt-test", args, io.Discard)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := maintenanceCommand(context.Background(), opts, "redxt-test", IO{Out: &stdout, Err: &stderr})
	if code != ExitUsage {
		t.Fatalf("maintenanceCommand() = %d, want %d", code, ExitUsage)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if !strings.HasPrefix(stderr.String(), "redxt-test: maintenance: unknown command") {
		t.Fatalf("stderr = %q, want program-prefixed diagnostic", stderr.String())
	}
}
