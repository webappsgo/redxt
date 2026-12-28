package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

// RestoreAuthContext is the caller-determined state the AI.md PART 22
// "Restore Authorization" matrix decides on. The caller is responsible for
// determining DatabaseEmpty, IsRoot, and IsServiceUser from the running
// process; AdminAuthenticated is true only once the caller has itself
// verified the supplied admin credentials.
type RestoreAuthContext struct {
	// DatabaseEmpty is true on a first-run server with nothing to protect.
	DatabaseEmpty bool
	// IsRoot is true when the calling process has root/Administrator
	// privileges.
	IsRoot bool
	// IsServiceUser is true when the calling process runs as the
	// dedicated service account (not root, not a random user).
	IsServiceUser bool
	// AdminAuthenticated is true once the caller has independently
	// verified the admin credentials a service-user restore requires.
	AdminAuthenticated bool
}

// AuthorizeRestore implements the AI.md PART 22 "Restore Authorization"
// table exactly: empty database or root is always allowed; a service user
// needs verified admin credentials; anyone else is denied.
func AuthorizeRestore(ctx RestoreAuthContext) error {
	switch {
	case ctx.DatabaseEmpty:
		return nil
	case ctx.IsRoot:
		return nil
	case ctx.IsServiceUser && ctx.AdminAuthenticated:
		return nil
	default:
		return ErrNotAuthorized
	}
}

// RestoreOptions drives Service.Restore.
type RestoreOptions struct {
	BackupPath string
	// Password is required when BackupPath ends in ".enc".
	Password string
	// ScheduledBackupPassword is required for encrypted archives and is
	// stored encrypted under the restored server's encryption key.
	ScheduledBackupPassword string
	Auth                    RestoreAuthContext
	RestoredBy              string
	AuditSource             string
}

// RestoreResult reports what a successful restore did, including whether
// the Primary Admin must re-authenticate per AI.md PART 22 "Primary Admin
// Re-Setup on Restore" — true exactly when the restore happened onto an
// empty (i.e. new) server.
type RestoreResult struct {
	Manifest      Manifest
	NewServer     bool
	SetupToken    string
	OperatorToken string
}

// Restore implements `{project_name} --maintenance restore <backup-file>`.
// It runs the full AI.md PART 22 verification suite before touching
// anything — restore proceeds only if every check passes — then extracts
// each archived file to its real on-disk destination.
func (s *Service) Restore(opts RestoreOptions) (*RestoreResult, error) {
	if err := AuthorizeRestore(opts.Auth); err != nil {
		return nil, err
	}
	encryptedBackup := strings.HasSuffix(opts.BackupPath, ".enc")
	if encryptedBackup && opts.ScheduledBackupPassword == "" {
		return nil, fmt.Errorf("backup: a scheduled-backup password is required when restoring an encrypted archive")
	}

	report, err := s.verify(opts.BackupPath, opts.Password)
	if err != nil {
		return nil, err
	}

	appVer := version.Version()
	if report.Manifest.AppVersion != "" && report.Manifest.AppVersion != appVer {
		s.logger().Warnf("backup: restoring a backup created by app version %s into %s", report.Manifest.AppVersion, appVer)
	}

	raw, _, err := readBoundedArchive(opts.BackupPath, s.restoreLimits().MaxArchiveSize)
	if err != nil {
		return nil, err
	}
	archive := raw
	if strings.HasSuffix(opts.BackupPath, ".enc") {
		archive, err = decryptArchive(raw, opts.Password)
		if err != nil {
			return nil, err
		}
	}

	tmpDir, err := projectTempDir()
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	manifestJSON, entries, err := extractArchiveWithLimits(archive, tmpDir, s.restoreLimits())
	if err != nil {
		return nil, err
	}
	combinedArchiveSize := report.SizeBytes
	combinedExpandedSize := int64(len(manifestJSON)) + archiveEntriesSize(entries)
	combinedFileCount := len(entries) + 1
	if report.Manifest.Type == "incremental" {
		basePath := filepath.Join(filepath.Dir(opts.BackupPath), report.Manifest.BaseBackup)
		baseRaw, _, err := readBoundedArchive(basePath, s.restoreLimits().MaxArchiveSize)
		if err != nil {
			return nil, fmt.Errorf("backup: read incremental base: %w", err)
		}
		baseArchive := baseRaw
		if strings.HasSuffix(basePath, ".enc") {
			baseArchive, err = decryptArchive(baseRaw, opts.Password)
			if err != nil {
				return nil, err
			}
		}
		baseDir := filepath.Join(tmpDir, "base")
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			return nil, err
		}
		baseManifest, baseEntries, err := extractArchiveWithLimits(baseArchive, baseDir, s.restoreLimits())
		if err != nil {
			return nil, err
		}
		combinedArchiveSize += int64(len(baseRaw))
		combinedExpandedSize += int64(len(baseManifest)) + archiveEntriesSize(baseEntries)
		combinedFileCount += len(baseEntries) + 1
		entries = combineIncrementalEntries(baseEntries, entries, report.Manifest.Deleted)
	}
	if err := enforceCombinedRestoreLimits(combinedExpandedSize, combinedFileCount, combinedArchiveSize, s.restoreLimits()); err != nil {
		return nil, err
	}
	remoteTarget := config.NormalizeDatabaseDriver(s.DatabaseConfig.Type)
	if remoteTarget == "" {
		remoteTarget = database.DriverSQLite
	}
	remoteDB := (*database.DB)(nil)
	remoteHasData := false
	if remoteTarget != database.DriverSQLite {
		remoteDB, err = database.OpenServer(s.DatabaseConfig, s.Paths.DB)
		if err != nil {
			return nil, fmt.Errorf("backup: open remote restore target: %w", err)
		}
		defer func() { _ = remoteDB.Close() }()
		remoteHasData, err = database.RemoteApplicationData(context.Background(), remoteDB)
		if err != nil {
			return nil, err
		}
		if manifestHasSQLiteSource(report.Manifest) && !remoteHasData {
			if err := seedVerifiedSQLiteArchive(context.Background(), remoteDB, entries, tmpDir); err != nil {
				return nil, err
			}
		}
	}
	operatorToken, err := s.targetOperatorToken()
	if err != nil {
		return nil, err
	}
	operatorTokenGenerated := operatorToken == ""
	if operatorTokenGenerated {
		operatorToken, err = security.GenerateToken(security.PrefixAdmin)
		if err != nil {
			return nil, err
		}
	}
	setupToken := ""
	if opts.Auth.DatabaseEmpty {
		setupToken, err = security.GenerateSetupToken()
		if err != nil {
			return nil, err
		}
	}
	secretEntryFound := false
	for index := range entries {
		if entries[index].Name != "secrets.yml" {
			continue
		}
		entries[index].Data, err = setOperatorToken(entries[index].Data, operatorToken)
		if err != nil {
			return nil, fmt.Errorf("backup: restore secrets.yml: %w", err)
		}
		entries[index].Mode = 0o600
		secretEntryFound = true
	}
	if !secretEntryFound {
		secretData, err := setOperatorToken(nil, operatorToken)
		if err != nil {
			return nil, err
		}
		entries = append(entries, fileEntry{Name: "secrets.yml", Data: secretData, Mode: 0o600, ModTime: time.Now().UTC()})
	}
	if encryptedBackup {
		var serverYAML []byte
		secretIndex := -1
		for index := range entries {
			switch entries[index].Name {
			case "server.yml":
				serverYAML = entries[index].Data
			case "secrets.yml":
				secretIndex = index
			}
		}
		if len(serverYAML) == 0 || secretIndex < 0 {
			return nil, fmt.Errorf("backup: encrypted archive is missing its configuration or secrets file")
		}
		entries[secretIndex].Data, err = config.SetRestoredBackupPassword(serverYAML, entries[secretIndex].Data, opts.ScheduledBackupPassword)
		if err != nil {
			return nil, fmt.Errorf("backup: prepare scheduled-backup password: %w", err)
		}
	}
	externalCert, externalKey := false, false
	for _, entry := range entries {
		externalCert = externalCert || entry.Name == "ssl-external/cert"
		externalKey = externalKey || entry.Name == "ssl-external/key"
	}
	if s.SecurityLock != nil {
		s.SecurityLock.Lock()
		defer s.SecurityLock.Unlock()
	}

	for _, e := range entries {
		if e.Name == appSecretsFile {
			continue
		}
		if remoteDB != nil && (e.Name == database.ServerDBFile || e.Name == database.UsersDBFile) {
			continue
		}
		if e.Name == "server.yml" && (externalCert || externalKey) {
			certPath, keyPath := "", ""
			if externalCert {
				certPath = filepath.Join(s.Paths.SSL, "redxt-external-cert.pem")
			}
			if externalKey {
				keyPath = filepath.Join(s.Paths.SSL, "redxt-external-key.pem")
			}
			e.Data, err = rewriteExternalSSLPaths(e.Data, certPath, keyPath)
			if err != nil {
				return nil, fmt.Errorf("backup: rewrite restored SSL paths: %w", err)
			}
		}
		dest := s.restoreDestination(e.Name)
		if dest == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
			return nil, err
		}
		mode := os.FileMode(0o640)
		if privateBackupPath(e.Name) {
			mode = 0o600
		} else if e.Name == "security/pgp.pub.asc" {
			mode = 0o644
		}
		if err := os.WriteFile(dest, e.Data, mode); err != nil {
			return nil, err
		}
	}
	for _, entry := range entries {
		if entry.Name != appSecretsFile {
			continue
		}
		if remoteDB != nil {
			if err := database.EnsureServerSchema(context.Background(), remoteDB); err != nil {
				return nil, fmt.Errorf("backup: prepare remote application-secret database: %w", err)
			}
			err = restoreRemoteAppSecretsIfEmpty(context.Background(), remoteDB, entry.Data)
			if err != nil {
				return nil, err
			}
			break
		}
		db, err := database.OpenServer(s.DatabaseConfig, s.Paths.DB)
		if err != nil {
			return nil, fmt.Errorf("backup: open restored server database: %w", err)
		}
		err = restoreAppSecrets(context.Background(), db, entry.Data)
		closeErr := db.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, fmt.Errorf("backup: close restored server database: %w", closeErr)
		}
		break
	}
	if s.AfterRestore != nil {
		if err := s.AfterRestore(context.Background()); err != nil {
			s.logger().Warnf("backup: restored security-key publication is pending retry: %v", err)
		}
	}

	result := &RestoreResult{Manifest: report.Manifest, NewServer: opts.Auth.DatabaseEmpty}
	if operatorTokenGenerated {
		result.OperatorToken = operatorToken
	}
	if result.NewServer {
		if err := s.storeRestoreSetupToken(setupToken); err != nil {
			return nil, err
		}
		result.SetupToken = setupToken
	}

	s.auditFromSource(EventRestored, LevelInfo, actorOr(opts.RestoredBy), map[string]any{
		"filename":    filepath.Base(opts.BackupPath),
		"restored_by": actorOr(opts.RestoredBy),
	}, opts.AuditSource)
	return result, nil
}

func manifestHasSQLiteSource(manifest Manifest) bool {
	if manifest.SourceDriver != "" {
		return config.NormalizeDatabaseDriver(manifest.SourceDriver) == database.DriverSQLite
	}
	hasServer, hasUsers := false, false
	for _, name := range manifest.Contents {
		hasServer = hasServer || name == database.ServerDBFile
		hasUsers = hasUsers || name == database.UsersDBFile
	}
	return hasServer && hasUsers
}

func seedVerifiedSQLiteArchive(ctx context.Context, target *database.DB, entries []fileEntry, tempDir string) error {
	var serverData, usersData []byte
	for _, entry := range entries {
		switch entry.Name {
		case database.ServerDBFile:
			serverData = entry.Data
		case database.UsersDBFile:
			usersData = entry.Data
		}
	}
	if len(serverData) == 0 || len(usersData) == 0 {
		return fmt.Errorf("backup: SQLite source archive is missing server.db or users.db required to seed the remote database")
	}
	serverPath := filepath.Join(tempDir, "restore-seed-server.db")
	usersPath := filepath.Join(tempDir, "restore-seed-users.db")
	if err := os.WriteFile(serverPath, serverData, 0o600); err != nil {
		return fmt.Errorf("backup: stage restored server database: %w", err)
	}
	if err := os.WriteFile(usersPath, usersData, 0o600); err != nil {
		return fmt.Errorf("backup: stage restored users database: %w", err)
	}
	if err := database.EnsureServerSchema(ctx, target); err != nil {
		return fmt.Errorf("backup: prepare remote server schema for restore: %w", err)
	}
	if err := database.EnsureUsersSchema(ctx, target); err != nil {
		return fmt.Errorf("backup: prepare remote users schema for restore: %w", err)
	}
	if err := database.SeedRemoteFromSQLite(ctx, target, serverPath, usersPath); err != nil {
		return fmt.Errorf("backup: seed empty remote database from SQLite archive: %w", err)
	}
	return nil
}

func (s *Service) storeRestoreSetupToken(token string) error {
	db, err := database.OpenServer(s.DatabaseConfig, s.Paths.DB)
	if err != nil {
		return fmt.Errorf("backup: open restored server database: %w", err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		return fmt.Errorf("backup: prepare restored server database: %w", err)
	}
	generate := func() (string, error) { return security.HashToken(token), nil }
	if _, _, _, err := database.GetSecret(ctx, db, security.SecretRestoreReauthToken); err == nil {
		if err := database.RotateSecret(ctx, db, security.SecretRestoreReauthToken, generate, 0); err != nil {
			return fmt.Errorf("backup: store restored reauthentication token: %w", err)
		}
	} else if errors.Is(err, database.ErrSecretNotFound) {
		if _, _, err := database.EnsureSecret(ctx, db, security.SecretRestoreReauthToken, generate); err != nil {
			return fmt.Errorf("backup: store restored reauthentication token: %w", err)
		}
	} else {
		return fmt.Errorf("backup: read restored setup token: %w", err)
	}
	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`INSERT INTO restore_reauth_state (id, pending, updated_at)
		 VALUES (1, 1, ?)
		 ON CONFLICT (id) DO UPDATE SET pending = 1, updated_at = excluded.updated_at`,
		database.FormatTime(time.Now().UTC())); err != nil {
		return fmt.Errorf("backup: mark restored admin for re-authentication: %w", err)
	}
	return nil
}

func (s *Service) targetOperatorToken() (string, error) {
	paths := []string{filepath.Join(s.Paths.Config, "secrets.yml")}
	for _, dropInDir := range []string{filepath.Join(s.Paths.Config, "server.d"), filepath.Join(s.Paths.Config, "yaml.d")} {
		dropIns, err := os.ReadDir(dropInDir)
		if err != nil && !os.IsNotExist(err) {
			return "", fmt.Errorf("backup: scan operator token drop-ins: %w", err)
		}
		for _, entry := range dropIns {
			if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			ext := filepath.Ext(entry.Name())
			if ext != ".yml" && ext != ".yaml" {
				continue
			}
			candidate := filepath.Join(dropInDir, entry.Name())
			resolved, err := filepath.EvalSymlinks(candidate)
			if err != nil {
				continue
			}
			relative, err := filepath.Rel(dropInDir, resolved)
			if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) || filepath.IsAbs(relative) {
				continue
			}
			paths = append(paths, candidate)
		}
	}
	paths = append(paths, s.Paths.ConfigFile)
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("backup: read current operator token source %s: %w", filepath.Base(path), err)
		}
		token, err := operatorTokenFromYAML(data)
		if err != nil {
			return "", fmt.Errorf("backup: read current operator token source %s: %w", filepath.Base(path), err)
		}
		if token != "" {
			return token, nil
		}
	}
	return "", nil
}

func combineIncrementalEntries(base, changed []fileEntry, deleted []string) []fileEntry {
	combined := make(map[string]fileEntry, len(base)+len(changed))
	for _, entry := range base {
		combined[entry.Name] = entry
	}
	for _, entry := range changed {
		combined[entry.Name] = entry
	}
	for _, name := range deleted {
		delete(combined, name)
	}
	entries := make([]fileEntry, 0, len(combined))
	for _, entry := range combined {
		entries = append(entries, entry)
	}
	return entries
}

// restoreDestination maps one archive entry name back to its real
// filesystem path, mirroring collectEntries' naming exactly. An entry name
// this package never writes returns "" and is skipped rather than trusted.
func (s *Service) restoreDestination(name string) string {
	switch {
	case name == "security/pgp.pub.asc":
		return filepath.Join(s.Paths.Config, name)
	case name == "security/pgp.priv.asc.enc", name == "security/keyservers.state":
		return filepath.Join(s.Paths.Config, name)
	case name == "server.yml":
		return s.Paths.ConfigFile
	case name == "secrets.yml":
		return filepath.Join(s.Paths.Config, "secrets.yml")
	case name == database.ServerDBFile:
		return dbPath(s.Paths, database.ServerDBFile)
	case name == database.UsersDBFile:
		return dbPath(s.Paths, database.UsersDBFile)
	case name == appSecretsFile:
		return ""
	case strings.HasPrefix(name, "template/"):
		return filepath.Join(s.Paths.Config, name)
	case strings.HasPrefix(name, "theme/"):
		return filepath.Join(s.Paths.Config, name)
	case strings.HasPrefix(name, "server.d/"):
		return filepath.Join(s.Paths.Config, name)
	case strings.HasPrefix(name, "yaml.d/"):
		return filepath.Join(s.Paths.Config, "server.d", strings.TrimPrefix(name, "yaml.d/"))
	case strings.HasPrefix(name, "assets/"):
		return filepath.Join(s.Paths.Data, name)
	case strings.HasPrefix(name, "ssl/"):
		return filepath.Join(s.Paths.SSL, strings.TrimPrefix(name, "ssl/"))
	case name == "ssl-external/cert":
		return filepath.Join(s.Paths.SSL, "redxt-external-cert.pem")
	case name == "ssl-external/key":
		return filepath.Join(s.Paths.SSL, "redxt-external-key.pem")
	case strings.HasPrefix(name, "data/"):
		return filepath.Join(s.Paths.Data, strings.TrimPrefix(name, "data/"))
	default:
		return ""
	}
}

func privateBackupPath(name string) bool {
	return name == "server.yml" || name == "secrets.yml" ||
		name == "security/pgp.priv.asc.enc" || name == "security/keyservers.state" ||
		strings.HasPrefix(name, "server.d/") || strings.HasPrefix(name, "yaml.d/") || strings.HasPrefix(name, "assets/") ||
		strings.HasPrefix(name, "ssl/") || strings.HasPrefix(name, "ssl-external/")
}
