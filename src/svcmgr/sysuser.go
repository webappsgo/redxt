package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// ErrSystemUserToolsUnavailable reports that the host has no supported
// commands for creating the dedicated service account.
var ErrSystemUserToolsUnavailable = errors.New("service: system account tools unavailable")

// reservedIDs are UIDs/GIDs used by well-known services across distros.
// NEVER use these even if they appear available on the current system.
// Verbatim per AI.md PART 24 "Go Implementation".
var reservedIDs = map[int]bool{
	// nobody
	65534: true,
	// systemd-*, docker
	999: true, 998: true, 997: true, 996: true, 995: true,
	// systemd-*, kvm
	994: true, 993: true, 992: true, 991: true, 990: true,
	// sgx, pipewire, colord
	989: true, 988: true, 987: true, 986: true, 985: true,
	// avahi, rtkit, saned
	984: true, 983: true, 982: true, 981: true, 980: true,
	// Database and common services (101-110, 170-179)
	101: true, 102: true, 103: true, 104: true, 105: true,
	106: true, 107: true, 108: true, 109: true, 110: true,
	170: true, 171: true, 172: true, 173: true, 174: true,
	175: true, 176: true, 177: true, 178: true, 179: true,
}

// IDLookup resolves whether a UID or GID is already taken. Production code
// uses osIDLookup (os/user); tests inject a fake so no real /etc/passwd or
// /etc/group lookup ever happens.
type IDLookup interface {
	LookupUID(id int) (taken bool)
	LookupGID(id int) (taken bool)
}

// osIDLookup is the production IDLookup backed by os/user.
type osIDLookup struct{}

// NewOSIDLookup returns the production IDLookup backed by os/user.
func NewOSIDLookup() IDLookup { return osIDLookup{} }

func (osIDLookup) LookupUID(id int) bool {
	_, err := user.LookupId(strconv.Itoa(id))
	return err == nil
}

func (osIDLookup) LookupGID(id int) bool {
	_, err := user.LookupGroupId(strconv.Itoa(id))
	return err == nil
}

// LinuxIDRangeTop and LinuxIDRangeBottom bound the Linux/BSD safe system ID
// range (AI.md PART 24 "Safe range recommendation: 200-899").
const (
	LinuxIDRangeTop    = 899
	LinuxIDRangeBottom = 200
)

// DarwinIDRangeTop and DarwinIDRangeBottom bound the macOS safe system ID
// range (AI.md PART 24 "Safe range recommendation: 200-399").
const (
	DarwinIDRangeTop    = 399
	DarwinIDRangeBottom = 200
)

// FindAvailableSystemID finds an unused ID in [bottom, top], scanning from
// top down to bottom, skipping reservedIDs and any ID where either the UID
// or the GID already resolves to an existing account. AI.md PART 24
// "UID/GID Selection Logic" / "Go Implementation".
func FindAvailableSystemID(lookup IDLookup, top, bottom int) (int, error) {
	for id := top; id >= bottom; id-- {
		if reservedIDs[id] {
			continue
		}
		if lookup.LookupUID(id) {
			continue
		}
		if lookup.LookupGID(id) {
			continue
		}
		return id, nil
	}
	return 0, fmt.Errorf("service: no available UID/GID in safe range %d-%d", bottom, top)
}

// FindAvailableLinuxSystemID finds an available ID in the Linux/BSD safe
// range (200-899).
func FindAvailableLinuxSystemID(lookup IDLookup) (int, error) {
	return FindAvailableSystemID(lookup, LinuxIDRangeTop, LinuxIDRangeBottom)
}

// FindAvailableMacOSSystemID finds an available ID in the macOS safe range
// (200-399).
func FindAvailableMacOSSystemID(lookup IDLookup) (int, error) {
	return FindAvailableSystemID(lookup, DarwinIDRangeTop, DarwinIDRangeBottom)
}

// FileLookup reports whether a path exists on disk. Production code uses
// osFileLookup (os.Stat); tests inject a fake in-memory set.
type FileLookup interface {
	Exists(path string) bool
}

// osFileLookup is the production FileLookup backed by os.Stat.
type osFileLookup struct{}

// NewOSFileLookup returns the production FileLookup backed by os.Stat.
func NewOSFileLookup() FileLookup { return osFileLookup{} }

func (osFileLookup) Exists(path string) bool {
	return statExists(path)
}

// NologinShell resolves the nologin shell to use for the dedicated Linux
// service account: /sbin/nologin when present, otherwise
// /usr/sbin/nologin. AI.md PART 24 "System User Requirements" documents
// both forms; the literal useradd example uses /sbin/nologin, which is
// what this returns whenever it exists.
func NologinShell(fl FileLookup) string {
	if fl.Exists("/sbin/nologin") {
		return "/sbin/nologin"
	}
	if fl.Exists("/usr/sbin/nologin") {
		return "/usr/sbin/nologin"
	}
	return "/sbin/nologin"
}

// LinuxCreateCommands returns the groupadd/useradd invocations that create
// the dedicated system group and user with matching UID/GID. Verbatim per
// AI.md PART 24 "Platform-Specific Commands" > Linux, with the shell
// resolved via NologinShell.
func LinuxCreateCommands(name string, id int, homeDir, shell string) [][]string {
	return [][]string{
		{"groupadd", "--system", "--gid", strconv.Itoa(id), name},
		{
			"useradd", "--system",
			"--uid", strconv.Itoa(id),
			"--gid", strconv.Itoa(id),
			"--home-dir", homeDir,
			"--shell", shell,
			"--comment", name + " service account",
			name,
		},
	}
}

// DarwinCreateCommands returns the dscl invocations that create the
// dedicated group and hidden system user. Verbatim per AI.md PART 24
// "Go Implementation (macOS)".
func DarwinCreateCommands(name string, id int, homeDir string) [][]string {
	return [][]string{
		{"dscl", ".", "-create", "/Groups/" + name},
		{"dscl", ".", "-create", "/Groups/" + name, "PrimaryGroupID", strconv.Itoa(id)},
		{"dscl", ".", "-create", "/Groups/" + name, "Password", "*"},
		{"dscl", ".", "-create", "/Users/" + name},
		{"dscl", ".", "-create", "/Users/" + name, "UniqueID", strconv.Itoa(id)},
		{"dscl", ".", "-create", "/Users/" + name, "PrimaryGroupID", strconv.Itoa(id)},
		{"dscl", ".", "-create", "/Users/" + name, "UserShell", "/usr/bin/false"},
		{"dscl", ".", "-create", "/Users/" + name, "RealName", name + " service account"},
		{"dscl", ".", "-create", "/Users/" + name, "NFSHomeDirectory", homeDir},
		{"dscl", ".", "-create", "/Users/" + name, "Password", "*"},
		{"dscl", ".", "-create", "/Users/" + name, "IsHidden", "1"},
	}
}

// FreeBSDCreateCommands returns the pw invocations that create the
// dedicated group and user with matching UID/GID. Verbatim per AI.md
// PART 24 "Platform-Specific Commands" > FreeBSD.
func FreeBSDCreateCommands(name string, id int, homeDir string) [][]string {
	return [][]string{
		{"pw", "groupadd", "-n", name, "-g", strconv.Itoa(id)},
		{
			"pw", "useradd",
			"-n", name,
			"-u", strconv.Itoa(id),
			"-g", strconv.Itoa(id),
			"-d", homeDir,
			"-s", "/usr/sbin/nologin",
			"-c", name + " service account",
		},
	}
}

// CreateCommands dispatches to the per-OS command builder for goos. Windows
// returns (nil, nil): Windows services run as the auto-managed Virtual
// Service Account (NT SERVICE\{internal_name}), so no account is created.
func CreateCommands(goos, name string, id int, homeDir string, fl FileLookup, paths PathLookup) ([][]string, error) {
	name = strings.ToLower(name)
	switch goos {
	case "linux":
		if paths == nil || fl == nil {
			return nil, fmt.Errorf("service: Linux account tool and file lookups are required")
		}
		switch {
		case available(paths, "groupadd") && available(paths, "useradd"):
			return LinuxCreateCommands(name, id, homeDir, NologinShell(fl)), nil
		case available(paths, "addgroup") && available(paths, "adduser"):
			return BusyBoxCreateCommands(name, id, homeDir), nil
		default:
			return nil, fmt.Errorf("%w: Linux requires useradd/groupadd or BusyBox adduser/addgroup", ErrSystemUserToolsUnavailable)
		}
	case "darwin":
		if paths == nil || !available(paths, "dscl") {
			return nil, fmt.Errorf("%w: macOS requires dscl", ErrSystemUserToolsUnavailable)
		}
		return DarwinCreateCommands(name, id, homeDir), nil
	case "freebsd", "openbsd", "netbsd":
		if paths == nil || !available(paths, "pw") {
			return nil, fmt.Errorf("%w: BSD requires pw", ErrSystemUserToolsUnavailable)
		}
		return FreeBSDCreateCommands(name, id, homeDir), nil
	case "windows":
		return nil, nil
	default:
		return nil, fmt.Errorf("service: unsupported GOOS %q for system user creation", goos)
	}
}

// BusyBoxCreateCommands returns the addgroup/adduser invocations used on
// Linux hosts without shadow's groupadd and useradd tools.
func BusyBoxCreateCommands(name string, id int, homeDir string) [][]string {
	return [][]string{
		{"addgroup", "-S", "-g", strconv.Itoa(id), name},
		{"adduser", "-S", "-D", "-H", "-u", strconv.Itoa(id), "-G", name, "-h", homeDir, "-s", "/sbin/nologin", "-g", name + " service account", name},
	}
}

// RunAll executes every command in commands via r, stopping and returning
// the first error encountered.
func RunAll(r Runner, commands [][]string) error {
	for _, cmd := range commands {
		if len(cmd) == 0 {
			continue
		}
		if err := r.Run(cmd[0], cmd[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// Identity is the UID and primary GID used by the dedicated service account.
type Identity struct {
	UID int
	GID int
}

// AccountLookup resolves a local or directory-service account by name.
type AccountLookup interface {
	Lookup(name string) (*user.User, error)
}

type osAccountLookup struct{}

// NewOSAccountLookup returns the production account lookup.
func NewOSAccountLookup() AccountLookup { return osAccountLookup{} }

func (osAccountLookup) Lookup(name string) (*user.User, error) { return user.Lookup(name) }

// EnsureSystemUser returns the existing service identity or creates it using
// the platform commands specified in PART 24. Windows uses its Virtual
// Service Account and does not create a local account.
func EnsureSystemUser(goos, name, homeDir string, ids IDLookup, files FileLookup, runner Runner) (Identity, error) {
	return EnsureSystemUserWithLookup(goos, name, homeDir, ids, files, runner, NewOSAccountLookup())
}

// EnsureSystemUserWithLookup permits callers to inject account lookup while
// preserving the platform-specific create and validation behavior.
func EnsureSystemUserWithLookup(goos, name, homeDir string, ids IDLookup, files FileLookup, runner Runner, accounts AccountLookup) (Identity, error) {
	name = strings.ToLower(name)
	if goos == "windows" {
		return Identity{}, nil
	}
	if accounts == nil {
		return Identity{}, fmt.Errorf("service: account lookup is required")
	}
	existing, lookupErr := accounts.Lookup(name)
	if lookupErr == nil {
		return identityFromUser(goos, existing)
	}
	var missing user.UnknownUserError
	if !errors.As(lookupErr, &missing) {
		return Identity{}, fmt.Errorf("service: looking up system account %s: %w", name, lookupErr)
	}
	if ids == nil || files == nil || runner == nil {
		return Identity{}, fmt.Errorf("service: identity dependencies are required")
	}
	var id int
	var err error
	switch goos {
	case "darwin":
		id, err = FindAvailableMacOSSystemID(ids)
	case "linux", "freebsd", "openbsd", "netbsd":
		id, err = FindAvailableLinuxSystemID(ids)
	default:
		return Identity{}, fmt.Errorf("service: unsupported GOOS %q for system user creation", goos)
	}
	if err != nil {
		return Identity{}, err
	}
	commands, err := CreateCommands(goos, name, id, homeDir, files, NewOSPathLookup())
	if err != nil {
		return Identity{}, err
	}
	if err := RunAll(runner, commands); err != nil {
		return Identity{}, fmt.Errorf("service: creating system account %s: %w", name, err)
	}
	created, err := accounts.Lookup(name)
	if err != nil {
		return Identity{}, fmt.Errorf("service: looking up created account %s: %w", name, err)
	}
	return identityFromUser(goos, created)
}

func identityFromUser(goos string, account *user.User) (Identity, error) {
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return Identity{}, fmt.Errorf("service: invalid UID for %s: %w", account.Username, err)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return Identity{}, fmt.Errorf("service: invalid GID for %s: %w", account.Username, err)
	}
	if uid < 1 || uid > 999 || gid < 1 || gid > 999 {
		return Identity{}, fmt.Errorf("service: existing account %s is not a system account (UID/GID must be 1-999 and nonzero)", account.Username)
	}
	shell, err := accountLoginShell(goos, account.Username)
	if err != nil {
		return Identity{}, fmt.Errorf("service: checking shell for existing account %s: %w", account.Username, err)
	}
	if !isNonLoginShell(shell) {
		return Identity{}, fmt.Errorf("service: existing account %s has a login shell; refusing to use it as the service account", account.Username)
	}
	return Identity{UID: uid, GID: gid}, nil
}

func accountLoginShell(goos, name string) (string, error) {
	if goos == "darwin" {
		output, err := exec.Command("dscl", ".", "-read", "/Users/"+name, "UserShell").Output()
		if err != nil {
			return "", err
		}
		fields := strings.Fields(string(output))
		if len(fields) != 2 || fields[0] != "UserShell:" {
			return "", fmt.Errorf("unexpected dscl UserShell output")
		}
		return fields[1], nil
	}
	if getent, err := exec.LookPath("getent"); err == nil {
		if output, commandErr := exec.Command(getent, "passwd", name).Output(); commandErr == nil {
			if shell, ok := passwdShell(output, name); ok {
				return shell, nil
			}
		}
	}
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return "", err
	}
	if shell, ok := passwdShell(data, name); ok {
		return shell, nil
	}
	return "", fmt.Errorf("account is missing from /etc/passwd")
}

func passwdShell(data []byte, name string) (string, bool) {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) == 7 && fields[0] == name {
			return fields[6], true
		}
	}
	return "", false
}

func isNonLoginShell(shell string) bool {
	base := filepath.Base(strings.ToLower(strings.TrimSpace(shell)))
	return base == "nologin" || base == "false"
}

// ChownTree assigns every existing path below declared roots to the service
// account. It resolves each declared root, then skips symlinks found inside
// the tree so ownership changes do not escape through nested links.
func ChownTree(roots []string, identity Identity) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	for _, root := range roots {
		if root == "" {
			continue
		}
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			return fmt.Errorf("service: resolve ownership root %s: %w", root, err)
		}
		root = resolved
		err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if err := os.Chown(path, identity.UID, identity.GID); err != nil {
				return fmt.Errorf("service: chown %s: %w", path, err)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("service: setting ownership under %s: %w", root, err)
		}
	}
	return nil
}
