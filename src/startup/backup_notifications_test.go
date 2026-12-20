package startup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/backup"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
)

type backupNotificationCapture struct {
	called           bool
	succeeded        bool
	filename         string
	lifecycle        []bool
	databaseFailures int
	databaseMessage  string
	diskAlerts       int
}

func (c *backupNotificationCapture) NotifyBackupResult(_ context.Context, succeeded bool, filename string) {
	c.called = true
	c.succeeded = succeeded
	c.filename = filename
}

func (c *backupNotificationCapture) NotifyServerLifecycle(_ context.Context, started bool) {
	c.lifecycle = append(c.lifecycle, started)
}

func (c *backupNotificationCapture) NotifySchedulerFailure(context.Context, string) {}

func (c *backupNotificationCapture) NotifyDatabaseFailure(_ context.Context, _ time.Time, message string) {
	c.databaseFailures++
	c.databaseMessage = message
}

func (c *backupNotificationCapture) NotifyDiskLow(context.Context, string, int, uint64, int) {
	c.diskAlerts++
}

func TestRunBackupHourlyNotifiesOnFailure(t *testing.T) {
	notifier := &backupNotificationCapture{}
	root := t.TempDir()
	configPath := filepath.Join(root, "server.yml")
	if err := os.WriteFile(configPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write server config: %v", err)
	}
	server := &Server{
		Config: config.DefaultConfig(),
		Backup: &backup.Service{Paths: paths.Paths{
			Config: filepath.Dir(configPath), ConfigFile: configPath,
			DB: filepath.Join(root, "db"), Backup: filepath.Join(root, "backups"),
		}},
		adminNotifier: notifier,
	}

	err := server.runBackupHourly(context.Background())
	if !errors.Is(err, backup.ErrNoBaseBackup) {
		t.Fatalf("runBackupHourly error = %v, want ErrNoBaseBackup", err)
	}
	if !notifier.called || notifier.succeeded || notifier.filename != "" {
		t.Fatalf("backup notification = %+v, want a filename-free failure", notifier)
	}
}
