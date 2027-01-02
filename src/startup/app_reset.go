package startup

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"github.com/webappsgo/redxt/src/cache"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
)

type openedResetTarget struct {
	server *database.DB
	users  *database.DB
}

func runAppReset(ctx context.Context, resolved paths.Paths) (bool, error) {
	return runAppResetWithPolicy(ctx, resolved, config.AppReset, config.AppResetCutoff)
}

func runAppResetWithPolicy(ctx context.Context, resolved paths.Paths, enabled bool, cutoff string, instanceLocks ...*flock.Flock) (bool, error) {
	loaded, err := config.LoadReadOnly(resolved, config.StartupSettings{})
	if err != nil {
		return false, fmt.Errorf("read reset configuration: %w", err)
	}
	configExists := fileExists(resolved.ConfigFile)
	configRecordExists := configExists && loaded.Source("server.spec_version") != ""
	dbConfigs := appResetDatabaseConfigs(loaded)
	dbConfigs, err = orderResetDatabasesByPromotion(ctx, loaded, resolved.DB, dbConfigs)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s: WARN app reset skipped because a configured database is unavailable\n", paths.ProjectName())
		return false, nil
	}
	if len(dbConfigs) == 0 {
		dbConfigs = []config.Database{loaded.Server.Database}
	}
	driver := config.NormalizeDatabaseDriver(dbConfigs[0].Type)
	remote := driver != "" && driver != database.DriverSQLite
	serverPath, serverPathErr := database.SQLiteFilePath(dbConfigs[0], resolved.DB, database.ServerDBFile)
	usersPath, usersPathErr := database.SQLiteFilePath(dbConfigs[0], resolved.DB, database.UsersDBFile)
	serverDBExists := remote || serverPathErr == nil && pathExists(serverPath)
	usersDBExists := remote || usersPathErr == nil && pathExists(usersPath)
	if !serverDBExists && !usersDBExists && !configRecordExists {
		return false, nil
	}

	databaseHasApplicationTables := false
	databaseStale := false
	for index, dbConfig := range dbConfigs {
		if !remote && index > 0 {
			continue
		}
		var readDB *database.DB
		if config.NormalizeDatabaseDriver(dbConfig.Type) == database.DriverSQLite {
			readDB, err = database.OpenReadOnlyServer(dbConfig, resolved.DB)
			if os.IsNotExist(err) {
				continue
			}
		} else {
			readDB, err = database.OpenServer(dbConfig, resolved.DB)
		}
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "%s: WARN app reset skipped because the configured database is unavailable\n", paths.ProjectName())
			return false, nil
		}
		var inspectErr error
		hasTables, inspectErr := database.HasApplicationTables(ctx, readDB)
		if inspectErr != nil {
			_ = readDB.Close()
			return false, fmt.Errorf("inspect application database before reset: %w", inspectErr)
		}
		version, readErr := readSpecVersion(ctx, readDB)
		_ = readDB.Close()
		if readErr != nil && !missingResetRecord(readErr) {
			_, _ = fmt.Fprintf(os.Stderr, "%s: WARN app reset skipped because the template version could not be read\n", paths.ProjectName())
			return false, nil
		}
		databaseHasApplicationTables = databaseHasApplicationTables || hasTables
		databaseStale = databaseStale || hasTables && (version == "" || olderSpecVersion(version, cutoff))
	}

	configVersion := loaded.Server.SpecVersion
	installEvidence := configRecordExists || databaseHasApplicationTables || usersDBExists && !remote
	configStale := installEvidence && (!configRecordExists || olderSpecVersion(configVersion, cutoff))
	if !serverDBExists && usersDBExists {
		databaseStale = true
	}
	if !configStale && !databaseStale {
		return false, nil
	}
	if !enabled {
		_, _ = fmt.Fprintf(os.Stderr, "%s: WARN install is older than reset cutoff %s and app_reset is not set; no data was removed\n", paths.ProjectName(), cutoff)
		return false, nil
	}
	if len(instanceLocks) != 0 && instanceLocks[0] != nil {
		if err := takeExclusiveInstanceLock(instanceLocks[0]); err != nil {
			return false, err
		}
	}

	var linkedDatabaseFiles []string
	if databaseStale {
		clearApplicationCache(ctx, loaded, resolved.Config)
		linkedDatabaseFiles, _, err = resetConfiguredDatabases(ctx, dbConfigs, resolved.DB, usersDBExists, cutoff)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "%s: WARN app reset skipped because a configured database is unavailable\n", paths.ProjectName())
			return false, nil
		}
	}

	for _, file := range linkedDatabaseFiles {
		if err := removeLinkedDatabaseTarget(file); err != nil {
			return false, err
		}
	}
	if configStale {
		if err := loaded.WriteResetFiles(); err != nil {
			return false, fmt.Errorf("preserve database connection settings for reset: %w", err)
		}
		if err := wipeResetDirectories(resolved, loaded, databaseStale); err != nil {
			return false, err
		}
		if err := loaded.WriteResetSpecVersion(config.InstallSpecVersion()); err != nil {
			return false, fmt.Errorf("finish reset configuration marker: %w", err)
		}
	}
	_, _ = fmt.Fprintf(os.Stderr, "%s: WARN application data was reset for specification cutoff %s; configure the application again\n", paths.ProjectName(), cutoff)
	return true, nil
}

type databasePromotion struct {
	Member string `json:"member"`
	Epoch  int64  `json:"epoch"`
}

func orderResetDatabasesByPromotion(ctx context.Context, cfg *config.Config, dir string, configs []config.Database) ([]config.Database, error) {
	if len(configs) < 2 {
		return configs, nil
	}
	memberKeys := make(map[string]string, len(configs))
	rootRemote := config.NormalizeDatabaseDriver(cfg.Server.Database.Type) != "" && config.NormalizeDatabaseDriver(cfg.Server.Database.Type) != database.DriverSQLite
	if rootRemote {
		memberKeys[databaseConfigIdentity(cfg.Server.Database)] = "primary"
	}
	for _, member := range cfg.DB.Cluster {
		identity := databaseConfigIdentity(member.Connection())
		if _, exists := memberKeys[identity]; !exists {
			memberKeys[identity] = member.Key
		}
	}
	order := make([]int, len(configs))
	for index := range order {
		order[index] = index
	}
	selectedIndex := -1
	selectedEpoch := int64(-1)
	for index, connection := range configs {
		opened, err := database.OpenServer(connection, dir)
		if err != nil {
			return nil, err
		}
		promotion, found, readErr := readDatabasePromotion(ctx, opened)
		_ = opened.Close()
		if readErr != nil {
			return nil, readErr
		}
		if !found || promotion.Epoch < selectedEpoch {
			continue
		}
		key := memberKeys[databaseConfigIdentity(connection)]
		if promotion.Member != key {
			continue
		}
		if promotion.Epoch > selectedEpoch {
			selectedEpoch = promotion.Epoch
			selectedIndex = index
		}
	}
	if selectedIndex <= 0 {
		return configs, nil
	}
	selected := configs[selectedIndex]
	ordered := make([]config.Database, 0, len(configs))
	ordered = append(ordered, selected)
	for index, candidate := range configs {
		if index != selectedIndex {
			ordered = append(ordered, candidate)
		}
	}
	return ordered, nil
}

func readDatabasePromotion(ctx context.Context, db *database.DB) (databasePromotion, bool, error) {
	var promotion databasePromotion
	table := database.ResetTableName(db, "server_state")
	keyColumn := database.ResetStateKeyColumn(db)
	err := database.QueryRowContext(ctx, db, database.TimeoutSimple, func(row *sql.Row) error {
		var value string
		if err := row.Scan(&value); err != nil {
			return err
		}
		return json.Unmarshal([]byte(value), &promotion)
	}, "SELECT value FROM "+table+" WHERE "+keyColumn+" = 'db.promotion'")
	if errors.Is(err, sql.ErrNoRows) || err != nil && missingResetRecord(err) {
		return databasePromotion{}, false, nil
	}
	if err != nil {
		return databasePromotion{}, false, err
	}
	if promotion.Member == "" || promotion.Epoch < 0 {
		return databasePromotion{}, false, nil
	}
	return promotion, true, nil
}

func takeExclusiveInstanceLock(lock *flock.Flock) error {
	if err := lock.Unlock(); err != nil {
		return fmt.Errorf("startup: release shared instance lock: %w", err)
	}
	locked, err := lock.TryLock()
	if err != nil {
		return fmt.Errorf("startup: already running: cannot acquire exclusive instance lock: %w", err)
	}
	if !locked {
		return fmt.Errorf("startup: already running: cannot acquire exclusive instance lock")
	}
	return nil
}

func appResetDatabaseConfigs(cfg *config.Config) []config.Database {
	if cfg == nil {
		return nil
	}
	primary := cfg.Server.Database
	if config.NormalizeDatabaseDriver(primary.Type) == database.DriverSQLite && primary.URL == "" && len(cfg.DB.Cluster) > 0 {
		primary = cfg.DB.Cluster[0].Connection()
	}
	configs := []config.Database{primary}
	seen := map[string]struct{}{databaseConfigIdentity(primary): {}}
	for _, member := range cfg.DB.Cluster {
		candidate := member.Connection()
		identity := databaseConfigIdentity(candidate)
		if _, exists := seen[identity]; exists {
			continue
		}
		seen[identity] = struct{}{}
		configs = append(configs, candidate)
	}
	return configs
}

func databaseConfigIdentity(cfg config.Database) string {
	if cfg.URL != "" {
		return config.NormalizeDatabaseDriver(cfg.Type) + "|" + cfg.URL
	}
	return fmt.Sprintf("%s|%s|%d|%s", config.NormalizeDatabaseDriver(cfg.Type), cfg.Host, cfg.Port, cfg.Name)
}

func resetConfiguredDatabases(ctx context.Context, configs []config.Database, dir string, usersExists bool, cutoff string, beforeReset ...func()) ([]string, bool, error) {
	targets := make([]openedResetTarget, 0, len(configs))
	closeTargets := func() {
		for _, target := range targets {
			_ = target.users.Close()
			_ = target.server.Close()
		}
	}
	for _, cfg := range configs {
		if config.NormalizeDatabaseDriver(cfg.Type) == database.DriverSQLite && len(targets) > 0 {
			continue
		}
		server, err := database.OpenServer(cfg, dir)
		if err != nil {
			closeTargets()
			return nil, false, err
		}
		target := openedResetTarget{server: server}
		if usersExists {
			target.users, err = database.OpenUsers(cfg, dir)
			if err != nil {
				_ = server.Close()
				closeTargets()
				return nil, false, err
			}
		}
		targets = append(targets, target)
	}
	if len(targets) == 0 {
		return nil, false, nil
	}
	var linkedFiles []string
	resetOccurred := false
	reset := func() error {
		stale := false
		for _, target := range targets {
			memberStale, err := databaseStaleUnderLock(ctx, target.server, cutoff)
			if err != nil {
				return fmt.Errorf("recheck database before reset: %w", err)
			}
			stale = stale || memberStale
			if target.users != nil {
				usersStale, err := databaseStaleUnderLock(ctx, target.users, cutoff)
				if err != nil {
					return fmt.Errorf("recheck users database before reset: %w", err)
				}
				stale = stale || usersStale
			}
		}
		if !stale {
			return nil
		}
		resetOccurred = true
		if len(beforeReset) != 0 && beforeReset[0] != nil {
			beforeReset[0]()
		}
		for _, target := range targets {
			if err := database.ResetApplicationSchema(ctx, target.server); err != nil {
				return fmt.Errorf("reset server database: %w", err)
			}
			linkedFiles = append(linkedFiles, target.server.Path())
			if target.users != nil {
				if err := database.ResetApplicationSchema(ctx, target.users); err != nil {
					return fmt.Errorf("reset users database: %w", err)
				}
				linkedFiles = append(linkedFiles, target.users.Path())
			}
		}
		return nil
	}
	lockTarget := targets[0].server
	var err error
	if requiresClusterResetLock(lockTarget.Driver(), len(targets)) {
		lockTarget = clusterResetLockTarget(targets)
		if lockTarget == nil {
			closeTargets()
			return nil, false, fmt.Errorf("database: cluster reset has no supported initialization lock target")
		}
		err = database.WithClusterInitializationLock(ctx, lockTarget, reset)
	} else {
		err = reset()
	}
	closeTargets()
	return linkedFiles, resetOccurred, err
}

func requiresClusterResetLock(driver string, targetCount int) bool {
	switch driver {
	case database.DriverPostgres, database.DriverMySQL, database.DriverMSSQL:
		return true
	default:
		return targetCount > 1
	}
}

func clusterResetLockTarget(targets []openedResetTarget) *database.DB {
	for _, target := range targets {
		switch target.server.Driver() {
		case database.DriverPostgres, database.DriverMySQL, database.DriverMSSQL:
			return target.server
		}
	}
	return nil
}

func databaseStaleUnderLock(ctx context.Context, db *database.DB, cutoff string) (bool, error) {
	hasTables, err := database.HasApplicationTables(ctx, db)
	if err != nil || !hasTables {
		return false, err
	}
	version, err := readSpecVersion(ctx, db)
	if err != nil && !missingResetRecord(err) {
		return false, err
	}
	return version == "" || olderSpecVersion(version, cutoff), nil
}

func removeLinkedDatabaseTarget(path string) error {
	if path == "" {
		return nil
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) || err == nil && info.Mode()&os.ModeSymlink == 0 {
		return nil
	}
	if err != nil {
		return fmt.Errorf("app reset: inspect linked database file: %w", err)
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("app reset: resolve linked database file: %w", err)
	}
	for _, candidate := range []string{target, target + "-wal", target + "-shm", target + "-journal"} {
		if err := os.Remove(candidate); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("app reset: remove linked database file: %w", err)
		}
	}
	return nil
}

func clearApplicationCache(ctx context.Context, cfg *config.Config, configDir string) {
	if cfg == nil {
		return
	}
	settings := cfg.Server.Cache
	if settings.Type == "" || settings.Type == cache.TypeNone || settings.Type == cache.TypeMemory {
		return
	}
	client, err := cache.New(cache.Config{
		Type:          settings.Type,
		URL:           settings.URL,
		Host:          settings.Host,
		Port:          settings.Port,
		Username:      settings.Username,
		Password:      settings.Password,
		DB:            settings.DB,
		TLS:           settings.TLS,
		TLSSkipVerify: settings.TLSSkipVerify,
		TLSCA:         cacheTLSPath(configDir, settings.TLSCA),
		TLSCert:       cacheTLSPath(configDir, settings.TLSCert),
		TLSKey:        cacheTLSPath(configDir, settings.TLSKey),
		PoolSize:      settings.PoolSize,
		MinIdle:       settings.MinIdle,
		Timeout:       settings.Timeout.Duration(),
		Prefix:        settings.Prefix,
		TTL:           settings.TTL.Duration(),
		Cluster:       settings.Cluster,
		ClusterNodes:  settings.ClusterNodes,
	})
	if err == nil {
		defer func() { _ = client.Close() }()
		err = client.DeletePrefix(ctx, "")
	}
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "%s: WARN app reset could not clear application cache keys\n", paths.ProjectName())
	}
}

func readSpecVersion(ctx context.Context, db *database.DB) (string, error) {
	table := database.ResetTableName(db, "server_state")
	keyColumn := database.ResetStateKeyColumn(db)
	var version string
	err := database.QueryRowContext(ctx, db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&version)
	}, "SELECT value FROM "+table+" WHERE "+keyColumn+" = 'spec_version'")
	return version, err
}

func missingResetRecord(err error) bool {
	if errors.Is(err, sql.ErrNoRows) {
		return true
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such table") || strings.Contains(message, "no such column") || strings.Contains(message, "does not exist") || strings.Contains(message, "invalid object name")
}

func olderSpecVersion(value, cutoff string) bool {
	parts := strings.Split(strings.TrimSpace(value), ".")
	if len(parts) != 3 || len(parts[2]) != 12 {
		return true
	}
	for _, digit := range parts[2] {
		if digit < '0' || digit > '9' {
			return true
		}
	}
	return parts[2] < cutoff
}

func wipeResetDirectories(resolved paths.Paths, cfg *config.Config, resetDatabase ...bool) error {
	databaseWasReset := len(resetDatabase) != 0 && resetDatabase[0]
	defaults := paths.Defaults()
	var externalPaths []string
	if err := clearResetDirectory(resolved.Config, map[string]struct{}{"server.yml": {}, "secrets.yml": {}, "instance.lock": {}, "ssl": {}, "tor": {}, "i2p": {}, "server.d": {}}, true); err != nil {
		return err
	}
	if pathMatchesDefault(resolved.Data, defaults.Data) {
		if err := clearResetDirectory(resolved.Data, map[string]struct{}{"tor": {}, "i2p": {}}, false); err != nil {
			return err
		}
	} else {
		externalPaths = append(externalPaths, "data "+resolved.Data)
	}
	if pathMatchesDefault(resolved.DB, defaults.DB) {
		keep := map[string]struct{}{}
		if !databaseWasReset {
			keep[database.ServerDBFile] = struct{}{}
			keep[database.UsersDBFile] = struct{}{}
		}
		if err := clearResetDirectory(resolved.DB, keep, false); err != nil {
			return err
		}
	} else {
		externalPaths = append(externalPaths, "database "+resolved.DB)
	}
	if pathMatchesDefault(resolved.Cache, defaults.Cache) {
		if err := clearResetDirectory(resolved.Cache, nil, false); err != nil {
			return err
		}
	} else {
		externalPaths = append(externalPaths, "cache "+resolved.Cache)
	}
	if pathMatchesDefault(resolved.Logs, defaults.Logs) {
		filename := cfg.Logs.Audit.Filename
		keep := map[string]struct{}{filename: {}, filename + ".anchor": {}, "audit": {}}
		if err := clearResetDirectory(resolved.Logs, keep, false); err != nil {
			return err
		}
	} else {
		externalPaths = append(externalPaths, "log "+resolved.Logs)
	}
	if pathMatchesDefault(resolved.Backup, defaults.Backup) {
		if err := clearResetDirectory(resolved.Backup, nil, false); err != nil {
			return err
		}
	} else {
		externalPaths = append(externalPaths, "backup "+resolved.Backup)
	}
	if len(externalPaths) != 0 {
		_, _ = fmt.Fprintf(os.Stderr, "%s: WARN app reset left external directories untouched: %s\n", paths.ProjectName(), strings.Join(externalPaths, ", "))
	}
	return nil
}

func pathMatchesDefault(path, defaultPath string) bool {
	return filepath.Clean(path) == filepath.Clean(defaultPath)
}

func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func clearResetDirectory(path string, keep map[string]struct{}, clearDropIns bool) error {
	entries, err := os.ReadDir(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("app reset: read %s: %w", path, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if _, preserved := keep[name]; preserved {
			path := filepath.Join(path, name)
			info, statErr := os.Lstat(path)
			if statErr != nil {
				return fmt.Errorf("app reset: inspect %s: %w", path, statErr)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				if clearDropIns && name == "server.d" {
					if err := clearLinkedDropIns(path); err != nil {
						return err
					}
				}
				continue
			}
			if clearDropIns && name == "server.d" {
				if err := clearResetDirectory(path, nil, false); err != nil {
					return err
				}
				continue
			}
			continue
		}
		if err := removeResetPath(filepath.Join(path, name)); err != nil {
			return fmt.Errorf("app reset: remove %s: %w", filepath.Join(path, name), err)
		}
	}
	return nil
}

func clearLinkedDropIns(link string) error {
	target, err := filepath.EvalSymlinks(link)
	if err != nil {
		return fmt.Errorf("app reset: resolve linked drop-in directory %s: %w", link, err)
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		return fmt.Errorf("app reset: read linked drop-in directory %s: %w", link, err)
	}
	var preserved []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			preserved = append(preserved, name)
			continue
		}
		path := filepath.Join(target, name)
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("app reset: inspect linked drop-in %s: %w", path, err)
		}
		if info.IsDir() {
			preserved = append(preserved, name)
			continue
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("app reset: remove linked drop-in %s: %w", path, err)
		}
	}
	if len(preserved) != 0 {
		_, _ = fmt.Fprintf(os.Stderr, "%s: WARN app reset kept unowned entries in linked drop-in directory %s: %s\n", paths.ProjectName(), link, strings.Join(preserved, ", "))
	}
	return nil
}

func removeResetPath(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return os.Remove(path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := removeResetPath(filepath.Join(path, entry.Name())); err != nil {
			return err
		}
	}
	return os.Remove(path)
}

func recordSpecVersion(ctx context.Context, db *database.DB) error {
	table := database.ResetTableName(db, "server_state")
	keyColumn := database.ResetStateKeyColumn(db)
	query := "INSERT INTO " + table + " (" + keyColumn + ", value, updated_at) VALUES ('spec_version', ?, ?) ON CONFLICT (" + keyColumn + ") DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
	if db.Driver() == database.DriverMySQL {
		query = "INSERT INTO " + table + " (" + keyColumn + ", value, updated_at) VALUES ('spec_version', ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = VALUES(updated_at)"
	} else if db.Driver() == database.DriverMSSQL {
		query = "MERGE " + table + " AS target USING (SELECT 'spec_version' AS [key], @p1 AS value, @p2 AS updated_at) AS source ON target.[key] = source.[key] WHEN MATCHED THEN UPDATE SET value = source.value, updated_at = source.updated_at WHEN NOT MATCHED THEN INSERT ([key], value, updated_at) VALUES (source.[key], source.value, source.updated_at);"
	}
	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite, query, config.InstallSpecVersion(), database.FormatTime(time.Now().UTC())); err != nil {
		return fmt.Errorf("record template version: %w", err)
	}
	return nil
}
