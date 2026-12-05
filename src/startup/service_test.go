package startup

import (
	"bytes"
	"testing"
)

func TestSplitMaintenanceBackupArgs(t *testing.T) {
	tests := []struct {
		name                    string
		args                    []string
		file, password          string
		includeSSL, includeData bool
	}{
		{
			name:     "default includes no optional trees",
			args:     []string{"--password", "secret", "custom.tar.gz"},
			file:     "custom.tar.gz",
			password: "secret",
		},
		{
			name:        "optional content flags",
			args:        []string{"--include-ssl", "--include-data", "--password=secret"},
			password:    "secret",
			includeSSL:  true,
			includeData: true,
		},
		{
			name: "password flags do not become filename",
			args: []string{"--include-ssl", "-password=secret", "snapshot.tar.gz"},
			file: "snapshot.tar.gz", password: "secret", includeSSL: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			file, password, includeSSL, includeData := splitMaintenanceBackupArgs(test.args)
			if file != test.file || password != test.password || includeSSL != test.includeSSL || includeData != test.includeData {
				t.Fatalf("got (%q, %q, %t, %t), want (%q, %q, %t, %t)", file, password, includeSSL, includeData, test.file, test.password, test.includeSSL, test.includeData)
			}
		})
	}
}

func TestMaintenanceBackupPasswordReadsCommandEnvironment(t *testing.T) {
	t.Setenv("REDXT_BACKUP_PASSWORD", "private-backup-password")
	streams := IO{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}
	got, ok := maintenanceBackupPassword("", true, streams, "restore")
	if !ok || got != "private-backup-password" {
		t.Fatalf("maintenanceBackupPassword() = (%q, %t), want supplied password", got, ok)
	}
}

func TestScheduledBackupPasswordReadsCommandEnvironment(t *testing.T) {
	t.Setenv("REDXT_BACKUP_PASSWORD_NEW", "new-scheduled-password")
	got, ok := scheduledBackupPassword(true, IO{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}})
	if !ok || got != "new-scheduled-password" {
		t.Fatalf("scheduledBackupPassword() = (%q, %t), want supplied password", got, ok)
	}
}
