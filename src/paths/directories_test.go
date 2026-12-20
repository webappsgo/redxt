package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeDirPath(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "absolute path is preserved", input: "/var/lib/redxt", want: "/var/lib/redxt"},
		{name: "path is cleaned", input: "var//lib/redxt", want: filepath.Join("var", "lib", "redxt")},
		{name: "parent traversal is rejected", input: "var/../redxt", wantErr: true},
		{name: "control character is rejected", input: "var/\nredxt", wantErr: true},
		{name: "empty path is rejected", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := SafeDirPath(test.input)
			if (err != nil) != test.wantErr {
				t.Fatalf("SafeDirPath(%q) error = %v, wantErr %t", test.input, err, test.wantErr)
			}
			if err == nil && got != test.want {
				t.Fatalf("SafeDirPath(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}

func TestResolveWithDirectoryKeysAndPrecedence(t *testing.T) {
	for _, key := range []string{"CONFIG_DIR", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR", "DATABASE_DIR"} {
		t.Setenv(key, "")
	}
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	base := strings.Join([]string{
		"config:", "  dir: /ignored/config",
		"data:", "  dir: /base/data",
		"cache:", "  dir: /base/cache",
		"log:", "  dir: /base/logs",
		"backup:", "  dir: /base/backup", "",
	}, "\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	dropIn := strings.Join([]string{"data:", "  dir: /drop-in/data", "log:", "  dir: /drop-in/logs", ""}, "\n")
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "10-directories.yml"), []byte(dropIn), 0o600); err != nil {
		t.Fatal(err)
	}

	resolved := ResolveWith(Overrides{Config: configDir})
	if resolved.Config != configDir || resolved.ConfigFile != filepath.Join(configDir, "server.yml") {
		t.Fatalf("config.dir changed the config location: %#v", resolved)
	}
	if resolved.Data != "/drop-in/data" || resolved.Logs != "/drop-in/logs" {
		t.Fatalf("later drop-in directory settings did not win: %#v", resolved)
	}
	if resolved.Cache != "/base/cache" || resolved.Backup != "/base/backup" {
		t.Fatalf("base directory settings were not applied: %#v", resolved)
	}
	if resolved.DB != filepath.Join("/drop-in/data", "db") || resolved.Security != filepath.Join("/drop-in/data", "security") {
		t.Fatalf("data directory did not update derived locations: %#v", resolved)
	}

	t.Setenv("CACHE_DIR", "/environment/cache")
	precedence := ResolveWith(Overrides{
		Config: configDir,
		Data:   "/flag/data",
		Logs:   "/flag/logs",
		Backup: "/flag/backup",
	})
	if precedence.Data != "/flag/data" || precedence.Cache != "/environment/cache" || precedence.Logs != "/flag/logs" || precedence.Backup != "/flag/backup" {
		t.Fatalf("directory precedence was not flag > environment > key: %#v", precedence)
	}
}
