package startup

import (
	"bytes"
	"errors"
	"io"
	"os"
	osuser "os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/paths"
)

func TestMaskedServerToken(t *testing.T) {
	secret := "adm_0123456789abcdefghijklmnopqrstuv"
	got, err := maskedServerToken(secret)
	if err != nil {
		t.Fatal(err)
	}
	if got != "adm_"+strings.Repeat("•", 24)+"stuv" {
		t.Fatalf("maskedServerToken() = %q", got)
	}
	if strings.Contains(got, secret) || strings.Contains(got, "012345") {
		t.Fatalf("maskedServerToken() exposed secret material: %q", got)
	}
	for _, invalid := range []string{"", "usr_0123456789abcdefghijklmnopqrstuv", "adm_not-a-valid-token"} {
		if got, err := maskedServerToken(invalid); err == nil || got != "" {
			t.Fatalf("maskedServerToken(%q) = (%q, %v), want empty value and error", invalid, got, err)
		}
	}
}

func TestDiscloseSetupTokenReportsOutputFailure(t *testing.T) {
	var stderr bytes.Buffer
	token := "0123456789abcdef0123456789abcdef"
	code := discloseSetupToken(IO{Out: closedPipeWriter{}, Err: &stderr}, token)
	if code != ExitIOError {
		t.Fatalf("discloseSetupToken() = %d, want %d", code, ExitIOError)
	}
	if strings.Contains(stderr.String(), token) {
		t.Fatal("setup-token output failure disclosed the token on stderr")
	}
	want := "Error: the new setup token could not be displayed; run '--maintenance setup-token' again\n"
	if stderr.String() != want {
		t.Fatalf("stderr = %q, want %q", stderr.String(), want)
	}
}

func TestSetupTokenOwnerIDsRequiresServiceAccount(t *testing.T) {
	_, _, err := setupTokenOwnerIDs("redxt", func(string) (*osuser.User, error) {
		return nil, errors.New("account not found")
	})
	if err == nil || !strings.Contains(err.Error(), "lookup service account") {
		t.Fatalf("setupTokenOwnerIDs() error = %v, want service account lookup failure", err)
	}
}

type closedPipeWriter struct{}

func (closedPipeWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestMaintenanceTokenDoesNotCreateMissingConfiguration(t *testing.T) {
	dir := t.TempDir()
	streams := IO{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}
	code := maintenanceToken(paths.Paths{Config: dir, ConfigFile: filepath.Join(dir, "server.yml")}, streams)
	if code != ExitFailure {
		t.Fatalf("maintenanceToken() = %d, want failure without existing configuration", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("read-only token command created server.yml: stat error = %v", err)
	}
}

func TestServiceContextPassesResolvedDatabaseDirectory(t *testing.T) {
	resolved := paths.Paths{DB: filepath.Join(t.TempDir(), "database")}
	ctx := serviceContext(resolved, "redxt")
	if ctx.DBDir != resolved.DB {
		t.Fatalf("serviceContext DBDir = %q, want %q", ctx.DBDir, resolved.DB)
	}
}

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
