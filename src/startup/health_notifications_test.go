package startup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

func TestDatabaseCheckNotifiesAfterConfiguredConsecutiveFailures(t *testing.T) {
	db, err := database.Open(config.Database{Type: database.DriverSQLite}, t.TempDir(), database.ServerDBFile, "server")
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
	notifier := &backupNotificationCapture{}
	cfg := config.DefaultConfig()
	cfg.Server.Notifications.DatabaseError.Failures = 2
	server := &Server{Config: cfg, ServerDB: db, UsersDB: db, adminNotifier: notifier}
	for range 2 {
		if err := server.runDatabaseCheck(context.Background()); err != nil {
			t.Fatalf("run database check: %v", err)
		}
	}
	if notifier.databaseFailures != 1 || notifier.databaseMessage == "" {
		t.Fatalf("database notifications = %d, message %q; want one failure notification", notifier.databaseFailures, notifier.databaseMessage)
	}
}

func TestDatabaseErrorRedactsCredentials(t *testing.T) {
	got := redactDatabaseError("connect postgres://user:pass@db.test:5432/app?password=hunter2", "hunter2") // trufflehog:ignore
	if strings.Contains(got, "pass@") || strings.Contains(got, "hunter2") || !strings.Contains(got, "[redacted]") {
		t.Fatalf("redacted error = %q, credentials leaked or marker missing", got)
	}
}

func TestFilesystemVolumeIDDeduplicatesDirectoriesOnSameVolume(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "data")
	second := filepath.Join(root, "logs")
	for _, path := range []string{first, second} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatalf("create %s: %v", path, err)
		}
	}
	firstID, err := filesystemVolumeID(first)
	if err != nil {
		t.Fatalf("identify first volume: %v", err)
	}
	secondID, err := filesystemVolumeID(second)
	if err != nil {
		t.Fatalf("identify second volume: %v", err)
	}
	if firstID != secondID {
		t.Fatalf("volume IDs differ on same filesystem: %q, %q", firstID, secondID)
	}
	if config.DefaultConfig().Server.Scheduler.Tasks["database_check"].Schedule != "@every 1m" || config.DefaultConfig().Server.Scheduler.Tasks["disk_check"].Schedule != "@every 5m" {
		t.Fatal("health notification task schedules do not match the documented defaults")
	}
	if time.Duration(config.DefaultConfig().Server.Notifications.DiskLow.Repeat) != 24*time.Hour {
		t.Fatal("disk notification repeat default is not 24 hours")
	}
}
