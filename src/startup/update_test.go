package startup

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/cli"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/update"
)

func TestPersistedUpdateCheckStatusFreshAndStale(t *testing.T) {
	resolved := paths.Paths{DB: t.TempDir()}
	dbConfig := config.Database{Type: database.DriverSQLite}
	checkedAt := time.Now().UTC().Truncate(time.Second)
	release := &update.Release{TagName: "v9.9.9"}
	if err := saveUpdateCheckState(context.Background(), resolved, dbConfig, "stable", version.Version(), release, checkedAt); err != nil {
		t.Fatalf("saveUpdateCheckState: %v", err)
	}

	var output bytes.Buffer
	printUpdateCheckStatus(context.Background(), IO{Out: &output}, resolved, dbConfig)
	if !strings.Contains(output.String(), "Update check: available: v9.9.9") {
		t.Fatalf("fresh status = %q, want available version", output.String())
	}

	if err := saveUpdateCheckState(context.Background(), resolved, dbConfig, "stable", version.Version(), nil, checkedAt.Add(-49*time.Hour)); err != nil {
		t.Fatalf("save stale update result: %v", err)
	}
	output.Reset()
	printUpdateCheckStatus(context.Background(), IO{Out: &output}, resolved, dbConfig)
	if !strings.Contains(output.String(), "Update check: unknown") || !strings.Contains(output.String(), checkedAt.Add(-49*time.Hour).Format(time.RFC3339)) {
		t.Fatalf("stale status = %q, want unknown and last successful check time", output.String())
	}
}

func TestUpdateRequiresServiceUser(t *testing.T) {
	for _, test := range []struct {
		command string
		want    bool
	}{
		{command: "check", want: true},
		{command: "branch", want: true},
		{command: "yes", want: false},
		{command: "help", want: false},
	} {
		if got := updateRequiresServiceUser(&cli.Options{Update: test.command}); got != test.want {
			t.Errorf("updateRequiresServiceUser(%q) = %v, want %v", test.command, got, test.want)
		}
	}
	if updateRequiresServiceUser(nil) {
		t.Fatal("updateRequiresServiceUser(nil) = true, want false")
	}
}

func TestPersistedUpdateCheckStatusWithoutResultIsUnknown(t *testing.T) {
	var output bytes.Buffer
	printUpdateCheckStatus(context.Background(), IO{Out: &output}, paths.Paths{DB: t.TempDir()}, config.Database{Type: database.DriverSQLite})
	if got := output.String(); got != "Update check: unknown\n" {
		t.Fatalf("status without result = %q, want unknown", got)
	}
}

func TestServiceRestartSupportMatchesUpdateContract(t *testing.T) {
	for _, test := range []struct {
		manager string
		want    bool
	}{
		{manager: "systemd", want: true},
		{manager: "launchd", want: true},
		{manager: "runit", want: true},
		{manager: "s6", want: true},
		{manager: "rcd", want: true},
		{manager: "openrc", want: false},
		{manager: "sysv", want: false},
		{manager: "manual", want: false},
		{manager: "container", want: false},
	} {
		if got := serviceRestartsOnFailure(test.manager); got != test.want {
			t.Errorf("serviceRestartsOnFailure(%q) = %v, want %v", test.manager, got, test.want)
		}
	}
}

func TestFailedScheduledCheckKeepsLastSuccessfulResult(t *testing.T) {
	ctx := context.Background()
	resolved := paths.Paths{DB: t.TempDir()}
	dbConfig := config.Database{Type: database.DriverSQLite}
	checkedAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if err := saveUpdateCheckState(ctx, resolved, dbConfig, "stable", version.Version(), nil, checkedAt); err != nil {
		t.Fatalf("saveUpdateCheckState: %v", err)
	}
	db, err := database.OpenServer(dbConfig, resolved.DB)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	_, err = database.ExecContext(ctx, db, database.TimeoutWrite, `
		INSERT INTO scheduler_history (task_name, status, started_at)
		VALUES ('update_check', 'failed', ?)
	`, time.Now().UTC())
	closeErr := db.Close()
	if err != nil {
		t.Fatalf("insert failed task state: %v", err)
	}
	if closeErr != nil {
		t.Fatalf("close server database: %v", closeErr)
	}

	state, taskStatus, err := loadUpdateCheckState(ctx, resolved, dbConfig)
	if err != nil {
		t.Fatalf("loadUpdateCheckState: %v", err)
	}
	if state == nil || taskStatus != "failed" || !state.CheckedAt.Equal(checkedAt) || state.Available {
		t.Fatalf("state/status = (%+v, %q), want previous successful result and failed task", state, taskStatus)
	}
	var output, diagnostic bytes.Buffer
	printUpdateCheckStatus(ctx, IO{Out: &output, Err: &diagnostic}, resolved, dbConfig)
	if strings.Contains(output.String(), "failed;") || !strings.Contains(output.String(), "Update check: current") {
		t.Fatalf("stdout after failed attempt = %q", output.String())
	}
	if !strings.Contains(diagnostic.String(), "failed; showing last successful result") {
		t.Fatalf("stderr after failed attempt = %q", diagnostic.String())
	}
}
