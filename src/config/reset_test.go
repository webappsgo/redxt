package config

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var templateVersionPattern = regexp.MustCompile(`^# \{PROJECT_NAME\} GO SERVER Specification - (\d+\.\d+\.\d{12})$`)

func TestAppResetBuildValuesMatchProjectSpecifications(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	spec, err := os.ReadFile(filepath.Join(root, "SPEC.md"))
	if err != nil {
		t.Fatalf("read SPEC.md: %v", err)
	}
	settings := make(map[string]string)
	insideReset := false
	for _, line := range strings.Split(string(spec), "\n") {
		if strings.HasPrefix(line, "## ") {
			insideReset = line == "## App reset"
			continue
		}
		if !insideReset || strings.HasPrefix(strings.TrimSpace(line), "<!--") {
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if found && (key == "app_reset" || key == "set_by" || key == "reset_cutoff") {
			if _, duplicate := settings[key]; duplicate {
				t.Fatalf("SPEC.md repeats %s under ## App reset", key)
			}
			settings[key] = strings.TrimSpace(value)
		}
	}
	if ParseBoolOrDefault("app_reset", settings["app_reset"], false) != AppReset || settings["set_by"] != "specification" {
		t.Fatalf("AppReset=%t, SPEC.md settings=%v", AppReset, settings)
	}
	cutoff := settings["reset_cutoff"]
	if cutoff == "" {
		cutoff = AppResetCutoff
	}
	if cutoff != AppResetCutoff {
		t.Fatalf("AppResetCutoff=%q, SPEC.md cutoff=%q", AppResetCutoff, cutoff)
	}
	file, err := os.Open(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatalf("open AI.md: %v", err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		match := templateVersionPattern.FindStringSubmatch(scanner.Text())
		if len(match) == 2 {
			if match[1] != AppSpecVersion {
				t.Fatalf("AppSpecVersion=%q, AI.md version=%q", AppSpecVersion, match[1])
			}
			return
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan AI.md: %v", err)
	}
	t.Fatal("AI.md title does not contain a versioned specification line")
}

func TestInstallSpecVersionIncludesLaterResetCutoff(t *testing.T) {
	want := AppSpecVersion
	if AppReset && AppResetCutoff > AppSpecVersion[strings.LastIndexByte(AppSpecVersion, '.')+1:] {
		want = AppSpecVersion[:strings.LastIndexByte(AppSpecVersion, '.')+1] + AppResetCutoff
	}
	if got := InstallSpecVersion(); got != want {
		t.Fatalf("InstallSpecVersion() = %q, want %q", got, want)
	}
}

func TestWriteResetFilesKeepsOnlyDatabaseConnectionSettings(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.path = filepath.Join(dir, "server.yml")
	cfg.secretsPath = filepath.Join(dir, "secrets.yml")
	cfg.Server.Database = Database{Type: "postgres", URL: "postgres://redxt:database-password@db.example.test/redxt", SSLMode: "require"} // trufflehog:ignore
	cfg.Server.Cache = Cache{Type: "valkey", Password: "cache-password"}
	cfg.Server.Token = "operator-token"
	if err := cfg.WriteResetFiles(); err != nil {
		t.Fatalf("WriteResetFiles: %v", err)
	}
	server, err := os.ReadFile(cfg.path)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	secrets, err := os.ReadFile(cfg.secretsPath)
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if !strings.Contains(string(server), "driver: postgres") || !strings.Contains(string(server), "spec_version: \"0\"") || strings.Contains(string(server), "database-password") || strings.Contains(string(server), "operator-token") {
		t.Fatalf("reset server.yml does not contain only connection settings:\n%s", server)
	}
	if !strings.Contains(string(secrets), "database-password") || !strings.Contains(string(secrets), "cache-password") || strings.Contains(string(secrets), "operator-token") {
		t.Fatalf("reset secrets.yml did not retain only database credentials:\n%s", secrets)
	}
}

func TestWriteResetFilesRewritesSymlinkTargetsWithoutReplacingLinks(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	targetDir := filepath.Join(root, "targets")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	serverTarget := filepath.Join(targetDir, "server.yml")
	secretsTarget := filepath.Join(targetDir, "secrets.yml")
	if err := os.WriteFile(serverTarget, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretsTarget, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	serverLink := filepath.Join(configDir, "server.yml")
	secretsLink := filepath.Join(configDir, "secrets.yml")
	if err := os.Symlink(serverTarget, serverLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(secretsTarget, secretsLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	cfg := DefaultConfig()
	cfg.path = serverLink
	cfg.secretsPath = secretsLink
	cfg.Server.Database.Type = "postgres"
	cfg.Server.Database.URL = "postgres://db.example.test/redxt"
	if err := cfg.WriteResetFiles(); err != nil {
		t.Fatalf("WriteResetFiles: %v", err)
	}
	for _, link := range []string{serverLink, secretsLink} {
		info, err := os.Lstat(link)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("reset replaced symlink %s: info=%v err=%v", link, info, err)
		}
	}
	server, err := os.ReadFile(serverTarget)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(server), "driver: postgres") || !strings.Contains(string(server), "spec_version: \"0\"") {
		t.Fatalf("server symlink target does not hold the reset configuration:\n%s", server)
	}
}

func TestWriteResetSpecVersionReplacesInterruptedMarker(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  spec_version: \"0\"\ndb:\n  driver: postgres\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.path = path
	version := InstallSpecVersion()
	if err := cfg.WriteResetSpecVersion(version); err != nil {
		t.Fatalf("WriteResetSpecVersion: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "spec_version: \""+version+"\"") || !strings.Contains(string(data), "driver: postgres") {
		t.Fatalf("final reset marker lost required settings:\n%s", data)
	}
}

func TestWriteResetFilesPreservesDatabaseEnvironmentReferences(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(path, []byte("db:\n  driver: postgres\n  url: \"${DATABASE_URL}\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.path = path
	cfg.secretsPath = secretsPath
	cfg.sources = map[string]string{"db.url": path}
	connection := Database{Type: "postgres", URL: "postgres://redxt:password@db.example.test/redxt"} // trufflehog:ignore
	cfg.Server.Database = connection
	cfg.DB.Database = connection
	if err := cfg.WriteResetFiles(); err != nil {
		t.Fatalf("WriteResetFiles: %v", err)
	}
	server, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(server), "password") || strings.Contains(string(server), "${DATABASE_URL}") {
		t.Fatalf("database credential reference remained in server.yml:\n%s", server)
	}
	if !strings.Contains(string(secrets), "${DATABASE_URL}") {
		t.Fatalf("database environment reference was not preserved in secrets.yml:\n%s", secrets)
	}
}
