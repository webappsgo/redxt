package startup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gofrs/flock"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
)

func TestRequiresClusterResetLock(t *testing.T) {
	tests := []struct {
		name        string
		driver      string
		targetCount int
		want        bool
	}{
		{name: "single sqlite store", driver: database.DriverSQLite, targetCount: 1},
		{name: "single libsql instance", driver: database.DriverLibSQL, targetCount: 1},
		{name: "single postgres cluster primary", driver: database.DriverPostgres, targetCount: 1, want: true},
		{name: "single mysql cluster primary", driver: database.DriverMySQL, targetCount: 1, want: true},
		{name: "single mssql cluster primary", driver: database.DriverMSSQL, targetCount: 1, want: true},
		{name: "multiple targets", driver: database.DriverLibSQL, targetCount: 2, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := requiresClusterResetLock(test.driver, test.targetCount); got != test.want {
				t.Fatalf("requiresClusterResetLock(%q, %d) = %t, want %t", test.driver, test.targetCount, got, test.want)
			}
		})
	}
}

func TestAppResetDatabaseConfigsIncludesEveryConfiguredMember(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Database = config.Database{Type: database.DriverPostgres, URL: "postgres://primary.example/redxt"}
	cfg.DB.Cluster = config.DBClusterSettings{
		{Key: "postgres", Type: database.DriverPostgres, Database: config.Database{Type: database.DriverPostgres, URL: "postgres://primary.example/redxt"}},
		{Key: "2.mysql", Type: database.DriverMySQL, Database: config.Database{Type: database.DriverMySQL, URL: "mysql://second.example/redxt"}},
		{Key: "3.mssql", Type: database.DriverMSSQL, Database: config.Database{Type: database.DriverMSSQL, URL: "sqlserver://third.example/redxt"}},
	}

	got := appResetDatabaseConfigs(cfg)
	if len(got) != 3 {
		t.Fatalf("appResetDatabaseConfigs returned %d targets, want 3: %#v", len(got), got)
	}
	wantURLs := []string{
		"postgres://primary.example/redxt",
		"mysql://second.example/redxt",
		"sqlserver://third.example/redxt",
	}
	for index, want := range wantURLs {
		if got[index].URL != want {
			t.Errorf("database target %d URL = %q, want %q", index, got[index].URL, want)
		}
	}
}

func TestResetConfiguredDatabasesResetsStaleLaterConnectedStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Database{Type: database.DriverSQLite}
	serverDB, err := database.OpenServer(cfg, dir)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		_ = serverDB.Close()
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	usersDB, err := database.OpenUsers(cfg, dir)
	if err != nil {
		_ = serverDB.Close()
		t.Fatalf("OpenUsers: %v", err)
	}
	if err := database.EnsureUsersSchema(ctx, usersDB); err != nil {
		_ = usersDB.Close()
		_ = serverDB.Close()
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	if _, err := serverDB.ExecContext(ctx, `INSERT INTO server_state (key, value, updated_at) VALUES ('spec_version', '0.0.202612010000', '2026-12-01T00:00:00Z')`); err != nil {
		_ = usersDB.Close()
		_ = serverDB.Close()
		t.Fatalf("seed stale version: %v", err)
	}
	if err := usersDB.Close(); err != nil {
		_ = serverDB.Close()
		t.Fatalf("close stale users database: %v", err)
	}
	if err := serverDB.Close(); err != nil {
		t.Fatalf("close stale database: %v", err)
	}

	linkedFiles, reset, err := resetConfiguredDatabases(ctx, []config.Database{cfg}, dir, true, config.AppResetCutoff)
	if err != nil {
		t.Fatalf("reset newly connected stale database: %v", err)
	}
	if !reset {
		t.Fatal("newly connected stale database did not reset")
	}
	if len(linkedFiles) != 2 {
		t.Fatalf("reset returned linked files %v, want server and users databases", linkedFiles)
	}
	serverDB, err = database.OpenReadOnlyServer(cfg, dir)
	if err != nil {
		t.Fatalf("reopen connected database: %v", err)
	}
	defer serverDB.Close()
	if hasTables, err := database.HasApplicationTables(ctx, serverDB); err != nil || hasTables {
		t.Fatalf("newly connected database still has application tables: hasTables=%t err=%v", hasTables, err)
	}
	usersDB, err = database.OpenUsers(cfg, dir)
	if err != nil {
		t.Fatalf("reopen connected users database: %v", err)
	}
	defer usersDB.Close()
	if hasTables, err := database.HasApplicationTables(ctx, usersDB); err != nil || hasTables {
		t.Fatalf("newly connected users database still has application tables: hasTables=%t err=%v", hasTables, err)
	}
}

func TestRunAppResetDropsStaleSchemaAndKeepsCurrentDatabaseKeys(t *testing.T) {
	root := t.TempDir()
	resolved := paths.Paths{
		Config:     filepath.Join(root, "config"),
		ConfigFile: filepath.Join(root, "config", "server.yml"),
		Data:       filepath.Join(root, "data"),
		Cache:      filepath.Join(root, "cache"),
		Logs:       filepath.Join(root, "logs"),
		Backup:     filepath.Join(root, "backup"),
		DB:         filepath.Join(root, "db"),
	}
	for _, dir := range []string{resolved.Config, resolved.Data, resolved.Cache, resolved.Logs, resolved.Backup, resolved.DB} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(resolved.ConfigFile, []byte("db:\n  driver: sqlite\n"), 0o600); err != nil {
		t.Fatalf("write server.yml: %v", err)
	}
	lockPath := filepath.Join(resolved.Config, "instance.lock")
	if err := os.WriteFile(lockPath, []byte("lock marker"), 0o600); err != nil {
		t.Fatalf("write instance lock marker: %v", err)
	}
	serverDB, err := database.OpenServer(config.DefaultConfig().Server.Database, resolved.DB)
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	if err := database.EnsureServerSchema(context.Background(), serverDB); err != nil {
		_ = serverDB.Close()
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if err := serverDB.Close(); err != nil {
		t.Fatalf("close server db: %v", err)
	}
	serverDropIns := filepath.Join(resolved.Config, "server.d")
	if err := os.MkdirAll(serverDropIns, 0o700); err != nil {
		t.Fatalf("create drop-in directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(serverDropIns, "20-mail.yml"), []byte("notify: {}\n"), 0o600); err != nil {
		t.Fatalf("write drop-in: %v", err)
	}
	disabledReset, err := runAppResetWithPolicy(context.Background(), resolved, false, config.AppResetCutoff)
	if err != nil {
		t.Fatalf("run disabled app reset: %v", err)
	}
	if disabledReset {
		t.Fatal("disabled app reset reported a reset")
	}
	serverDB, err = database.OpenReadOnlyServer(config.DefaultConfig().Server.Database, resolved.DB)
	if err != nil {
		t.Fatalf("reopen server database after disabled reset: %v", err)
	}
	if _, err := serverDB.Query(`SELECT key FROM server_state`); err != nil {
		_ = serverDB.Close()
		t.Fatalf("disabled reset changed application tables: %v", err)
	}
	_ = serverDB.Close()
	reset, err := runAppReset(context.Background(), resolved)
	if err != nil {
		t.Fatalf("runAppReset: %v", err)
	}
	if !reset {
		t.Fatal("stale install did not reset")
	}
	if data, err := os.ReadFile(lockPath); err != nil || string(data) != "lock marker" {
		t.Fatalf("instance lock file was not preserved: data=%q err=%v", data, err)
	}
	if entries, err := os.ReadDir(serverDropIns); err != nil || len(entries) != 0 {
		t.Fatalf("drop-ins remain after reset: entries=%v err=%v", entries, err)
	}
	serverYAML, err := os.ReadFile(resolved.ConfigFile)
	if err != nil {
		t.Fatalf("read reset server.yml: %v", err)
	}
	if !strings.Contains(string(serverYAML), "driver: sqlite") || !strings.Contains(string(serverYAML), "spec_version: \""+config.InstallSpecVersion()+"\"") || strings.Contains(string(serverYAML), "notify:") {
		t.Fatalf("reset server.yml has the wrong contents:\n%s", serverYAML)
	}
	serverPath, err := database.SQLiteFilePath(config.DefaultConfig().Server.Database, resolved.DB, database.ServerDBFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(serverPath); err != nil {
		t.Fatalf("SQLite database file outside the owned reset tree was removed: %v", err)
	}
	serverDB, err = database.OpenReadOnlyServer(config.DefaultConfig().Server.Database, resolved.DB)
	if err != nil {
		t.Fatalf("reopen server database after reset: %v", err)
	}
	defer serverDB.Close()
	if hasTables, err := database.HasApplicationTables(context.Background(), serverDB); err != nil || hasTables {
		t.Fatalf("application tables remain after reset: hasTables=%t err=%v", hasTables, err)
	}
}

func TestResetWipeRemovesNestedSymlinksWithoutFollowingThem(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(configDir, "unowned-link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := clearResetDirectory(configDir, nil, false); err != nil {
		t.Fatalf("clearResetDirectory: %v", err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatalf("internal symlink remains: %v", err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "keep" {
		t.Fatalf("symlink target was changed: data=%q err=%v", data, err)
	}
}

func TestClearResetDirectoryKeepsRootAppPathSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "config-target")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "old-setting.yml"), []byte("old: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "config")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}
	if err := clearResetDirectory(link, nil, false); err != nil {
		t.Fatalf("clearResetDirectory: %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("app-root symlink was replaced or removed: info=%v err=%v", info, err)
	}
	if _, err := os.Lstat(filepath.Join(target, "old-setting.yml")); !os.IsNotExist(err) {
		t.Fatalf("reset did not clear the linked app directory: %v", err)
	}
}

func TestResetKeepsLinkedConfigDirectoriesAndClearsOnlyLinkedDropIns(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dropInTarget := filepath.Join(root, "drop-ins")
	outside := filepath.Join(root, "outside.txt")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dropInTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInTarget, "20-mail.yml"), []byte("notify: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInTarget, "operator.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("linked target"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dropInTarget, "30-linked.yaml")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	link := filepath.Join(configDir, "server.d")
	if err := os.Symlink(dropInTarget, link); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}
	for _, name := range []string{"ssl", "tor", "i2p"} {
		target := filepath.Join(root, name)
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, "keep.txt"), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(configDir, name)); err != nil {
			t.Skipf("directory symlinks are unavailable: %v", err)
		}
	}
	keep := map[string]struct{}{"server.d": {}, "ssl": {}, "tor": {}, "i2p": {}}
	if err := clearResetDirectory(configDir, keep, true); err != nil {
		t.Fatalf("clearResetDirectory: %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("server.d app-path symlink was removed: info=%v err=%v", info, err)
	}
	for _, path := range []string{filepath.Join(dropInTarget, "20-mail.yml"), filepath.Join(dropInTarget, "30-linked.yaml")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("linked drop-in %s remains: %v", path, err)
		}
	}
	if data, err := os.ReadFile(filepath.Join(dropInTarget, "operator.txt")); err != nil || string(data) != "keep" {
		t.Errorf("unowned linked-directory entry changed: data=%q err=%v", data, err)
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "linked target" {
		t.Errorf("linked drop-in target was followed: data=%q err=%v", data, err)
	}
	for _, name := range []string{"ssl", "tor", "i2p"} {
		path := filepath.Join(configDir, name)
		info, err := os.Lstat(path)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s app-path symlink was removed: info=%v err=%v", name, info, err)
		}
		if data, err := os.ReadFile(filepath.Join(root, name, "keep.txt")); err != nil || string(data) != name {
			t.Errorf("%s link target changed: data=%q err=%v", name, data, err)
		}
	}
}

func TestWipeResetDirectoriesLeavesConfiguredExternalPathsUntouched(t *testing.T) {
	root := t.TempDir()
	resolved := paths.Paths{
		Config: filepath.Join(root, "config"),
		Data:   filepath.Join(root, "external-data"),
		Cache:  filepath.Join(root, "external-cache"),
		Logs:   filepath.Join(root, "external-logs"),
		Backup: filepath.Join(root, "external-backup"),
		DB:     filepath.Join(root, "external-db"),
	}
	for _, path := range []string{resolved.Config, resolved.Data, resolved.Cache, resolved.Logs, resolved.Backup, resolved.DB} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatalf("create %s: %v", path, err)
		}
	}
	markerPaths := []string{
		filepath.Join(resolved.Data, "operator-data.txt"),
		filepath.Join(resolved.Cache, "operator-cache.txt"),
		filepath.Join(resolved.Logs, "operator-log.txt"),
		filepath.Join(resolved.Backup, "operator-backup.txt"),
		filepath.Join(resolved.DB, "operator-database.txt"),
	}
	for _, path := range markerPaths {
		if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
			t.Fatalf("write marker %s: %v", path, err)
		}
	}
	if err := wipeResetDirectories(resolved, config.DefaultConfig(), true); err != nil {
		t.Fatalf("wipeResetDirectories: %v", err)
	}
	for _, path := range markerPaths {
		if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
			t.Errorf("external path %s changed: data=%q err=%v", path, data, err)
		}
	}
}

func TestRemoveLinkedDatabaseTargetRemovesTargetAndSQLiteJournals(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "external.db")
	link := filepath.Join(root, "server.db")
	for _, path := range []string{target, target + "-wal", target + "-shm", target + "-journal"} {
		if err := os.WriteFile(path, []byte("application data"), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := removeLinkedDatabaseTarget(link); err != nil {
		t.Fatalf("remove linked database target: %v", err)
	}
	for _, path := range []string{target, target + "-wal", target + "-shm", target + "-journal"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("linked database artifact %s remains: %v", path, err)
		}
	}
	if _, err := os.Lstat(link); err != nil {
		t.Errorf("database symlink was removed before the directory wipe: %v", err)
	}
}

func TestTakeExclusiveInstanceLockRejectsAnotherRunningInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "instance.lock")
	first := flock.New(path)
	second := flock.New(path)
	if locked, err := first.TryRLock(); err != nil || !locked {
		t.Fatalf("first shared lock = %t, %v", locked, err)
	}
	defer func() { _ = first.Unlock() }()
	if locked, err := second.TryRLock(); err != nil || !locked {
		t.Fatalf("second shared lock = %t, %v", locked, err)
	}
	defer func() { _ = second.Unlock() }()
	if err := takeExclusiveInstanceLock(first); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("exclusive upgrade error = %v, want already-running error", err)
	}
}

func TestReadDatabasePromotionUsesServerStateRecord(t *testing.T) {
	db, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO server_state (key, value, updated_at) VALUES ('db.promotion', ?, '2027-01-01T00:00:00Z')`, `{"member":"2.postgres","epoch":7}`); err != nil {
		t.Fatal(err)
	}
	promotion, found, err := readDatabasePromotion(context.Background(), db)
	if err != nil || !found || promotion.Member != "2.postgres" || promotion.Epoch != 7 {
		t.Fatalf("read promotion = %#v, %t, %v", promotion, found, err)
	}
}
