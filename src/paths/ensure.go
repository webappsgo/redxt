package paths

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

// PermissionRepairOptions controls reporting and the audit-log mode
// exception from AI.md PART 8 step 8d3.
type PermissionRepairOptions struct {
	AuditGroupEnabled bool
	AuditFilename     string
	OnRepair          func(path string, oldMode, newMode os.FileMode)
	OnACLRepair       func(path string)
	OnWarning         func(path string, mode os.FileMode, err error)
}

// RepairAllPermissions enforces the every-start modes from AI.md PART 8
// over resolved application paths, including Windows private ACLs.
func RepairAllPermissions(p Paths, options PermissionRepairOptions) error {
	return repairAllPermissions(p, options)
}

// EnforcePrivateFileACL protects a newly created private file before it receives content.
func EnforcePrivateFileACL(path string) error {
	return enforcePrivateFileACL(path)
}

// Directory and file permissions. Root-owned system directories are
// world-readable; user-owned directories are private. See AI.md PART 8
// "Directory Validation Rules".
const (
	// DirModeSystem is the directory mode used when started elevated.
	DirModeSystem os.FileMode = 0o755
	// DirModeUser is the directory mode used when started unprivileged.
	DirModeUser os.FileMode = 0o700
	// DirModeSensitive is the mode for directories holding key material.
	DirModeSensitive os.FileMode = 0o700
	// PIDFileModeSystem is the mode of the PID file when started
	// elevated, where the file lives in a shared runtime directory and
	// service tooling has to read it.
	PIDFileModeSystem os.FileMode = 0o644
	// PIDFileModeUser is the mode of the PID file when started
	// unprivileged, where nothing outside the account may read it.
	PIDFileModeUser os.FileMode = 0o600
)

// startedElevated is captured ONCE at process start, before any
// privilege drop, and never re-evaluated. After the startup sequence
// drops privileges the effective UID changes, but the directory mode
// (system versus user) must not.
var startedElevated = IsPrivileged()

// StartedElevated reports whether the process began life with elevated
// privileges. Directory layout decisions must use this, never a live
// IsPrivileged call, because the answer changes after the privilege
// drop in startup step 8h.
func StartedElevated() bool {
	return startedElevated
}

// Overrides holds the directory values supplied on the command line.
// They take priority over environment variables and over the OS
// defaults. An empty field means "not supplied".
type Overrides struct {
	Config  string
	Data    string
	Cache   string
	Logs    string
	Backup  string
	PIDFile string
}

// ResolveWith returns the resolved paths with command-line overrides
// applied on top. Priority is CLI flag, then environment variable, then
// the OS default, which is the order AI.md PART 8 prescribes.
func ResolveWith(o Overrides) Paths {
	p := Resolve()
	if configDir, ok := resolvedDirectory(o.Config); ok {
		p.Config = configDir
		p.ConfigFile = filepath.Join(configDir, "server.yml")
		p.SSL = filepath.Join(configDir, "ssl")
	}
	directories := readDirectorySettings(p.Config)
	if os.Getenv("DATA_DIR") == "" && directories.data != "" {
		p.Data = directories.data
		p.Security = filepath.Join(p.Data, "security")
		if os.Getenv("DATABASE_DIR") == "" {
			p.DB = filepath.Join(p.Data, "db")
		}
	}
	if os.Getenv("CACHE_DIR") == "" && directories.cache != "" {
		p.Cache = directories.cache
	}
	if os.Getenv("LOG_DIR") == "" && directories.log != "" {
		p.Logs = directories.log
		p.LogFile = filepath.Join(p.Logs, "server.log")
	}
	if dataDir, ok := resolvedDirectory(o.Data); ok {
		p.Data = dataDir
		p.Security = filepath.Join(dataDir, "security")
		if os.Getenv("DATABASE_DIR") == "" {
			p.DB = filepath.Join(dataDir, "db")
		}
	}
	if cacheDir, ok := resolvedDirectory(o.Cache); ok {
		p.Cache = cacheDir
	}
	if logDir, ok := resolvedDirectory(o.Logs); ok {
		p.Logs = logDir
		p.LogFile = filepath.Join(logDir, "server.log")
	}
	if o.PIDFile != "" {
		p.PIDFile = o.PIDFile
	}
	switch {
	case o.Backup != "":
		if backupDir, ok := resolvedDirectory(o.Backup); ok {
			p.Backup = backupDir
		}
	case os.Getenv("BACKUP_DIR") != "":
		p.Backup = ResolveBackupDir("", p.Data)
	case directories.backup != "":
		p.Backup = directories.backup
	default:
		p.Backup = ResolveBackupDir("", p.Data)
	}
	return p
}

// ResolveBackupDir picks the backup directory. The system backup
// location wins whenever it is writable. When it is not, an elevated
// process falls back inside the data directory and never to a
// $HOME-derived path: a service account's HOME points at the data
// directory, so a $HOME fallback would nest user-style directories
// inside it.
func ResolveBackupDir(flagValue, dataDir string) string {
	if flagValue != "" {
		return flagValue
	}
	if v := os.Getenv("BACKUP_DIR"); v != "" {
		return v
	}
	if sys := SystemBackupDir(); isWritable(sys) {
		return sys
	}
	if StartedSystemMode() {
		return filepath.Join(dataDir, "backup")
	}
	return UserBackupDir()
}

// SystemBackupDir returns the system-level backup directory for this
// platform.
func SystemBackupDir() string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join("/Library/Backups", internalOrg, internalName)
	case "windows":
		return filepath.Join(os.Getenv("ProgramData"), "Backups", internalOrg, internalName)
	case "freebsd", "openbsd", "netbsd":
		return filepath.Join("/var/backups", internalOrg, internalName)
	default:
		return filepath.Join("/mnt/Backups", internalOrg, internalName)
	}
}

// UserBackupDir returns the per-user backup directory. It must never be
// called once the process has dropped privileges from an elevated
// start, because $HOME then belongs to the service account.
func UserBackupDir() string {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Backups", internalOrg, internalName)
	case "windows":
		return filepath.Join(os.Getenv("LOCALAPPDATA"), "Backups", internalOrg, internalName)
	default:
		return filepath.Join(home, ".local", "share", "Backups", internalOrg, internalName)
	}
}

// isWritable reports whether a directory can be created at path, by
// probing its parent with a uniquely named temporary file.
func isWritable(path string) bool {
	parent := filepath.Dir(path)
	info, err := os.Stat(parent)
	if err != nil || !info.IsDir() {
		return false
	}
	probe := filepath.Join(parent, ".write_test_"+strconv.FormatInt(time.Now().UnixNano(), 36))
	f, err := os.Create(probe)
	if err != nil {
		return false
	}
	_ = f.Close()
	_ = os.Remove(probe)
	return true
}

// DirMode returns the directory mode for the locked-in privilege level.
func DirMode() os.FileMode {
	if StartedSystemMode() {
		return DirModeSystem
	}
	return DirModeUser
}

// PIDFileMode returns the PID file mode for the locked-in privilege
// level, per the AI.md PART 8 "Directory Validation Rules" table.
func PIDFileMode() os.FileMode {
	if StartedSystemMode() {
		return PIDFileModeSystem
	}
	return PIDFileModeUser
}

// EnsureDir creates a directory, including any missing parents, and
// verifies that it is writable. A directory that already exists keeps
// its current mode; only newly created directories are given perm.
func EnsureDir(path string, perm os.FileMode) error {
	if path == "" {
		return fmt.Errorf("paths: refusing to create a directory with an empty path")
	}
	if err := os.MkdirAll(path, perm); err != nil {
		return fmt.Errorf("paths: creating %s: %w", path, err)
	}
	probe := filepath.Join(path, ".write-test")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		return fmt.Errorf("paths: %s is not writable: %w", path, err)
	}
	_ = os.Remove(probe)
	return nil
}

// EnsurePIDFile creates the directory that will hold the PID file.
func EnsurePIDFile(path string, perm os.FileMode) error {
	if path == "" {
		return fmt.Errorf("paths: refusing to create a PID directory with an empty path")
	}
	return EnsureDir(filepath.Dir(path), perm)
}

// EnsureAll creates every directory the server needs. General
// directories follow the locked-in privilege level; directories that
// hold key material or private data are always 0700.
func EnsureAll(p Paths) error {
	perm := DirMode()
	general := []string{p.Config, p.Data, p.Cache, p.Logs, p.Backup, p.DB}
	for _, dir := range general {
		if dir == "" {
			continue
		}
		if err := EnsureDir(dir, perm); err != nil {
			return err
		}
	}
	private := []string{p.SSL, p.Security}
	if p.Config != "" {
		for _, child := range []string{"server.d", "ssl", "tor", "i2p"} {
			private = append(private, filepath.Join(p.Config, child))
		}
	}
	if p.Data != "" {
		for _, child := range []string{
			"assets", "security", "tor", filepath.Join("tor", "site"),
			"i2p", filepath.Join("i2p", "site"),
		} {
			private = append(private, filepath.Join(p.Data, child))
		}
	}
	for _, dir := range private {
		if dir == "" {
			continue
		}
		if err := EnsureDir(dir, DirModeSensitive); err != nil {
			return err
		}
	}
	return nil
}
