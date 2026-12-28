package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// InitSystem identifies a host's service supervisor.
type InitSystem string

// Supported init systems, per AI.md PART 25 "Service Templates".
const (
	InitSystemd    InitSystem = "systemd"
	InitOpenRC     InitSystem = "openrc"
	InitSysVinit   InitSystem = "sysvinit"
	InitRunit      InitSystem = "runit"
	InitS6         InitSystem = "s6"
	InitRcd        InitSystem = "rcd"
	InitLaunchd    InitSystem = "launchd"
	InitWindowsSCM InitSystem = "windowsscm"
)

// DetectInit identifies the init system to target on goos, using fl to
// probe well-known marker files/binaries and pl to probe PATH tools.
// OpenRC and SysVinit share /etc/init.d/{name} - only one is ever
// installed, decided by the detection order below.
func DetectInit(goos string, fl FileLookup, pl PathLookup) (InitSystem, error) {
	switch goos {
	case "linux":
		return detectLinuxInit(fl, pl)
	case "darwin":
		return InitLaunchd, nil
	case "freebsd", "openbsd", "netbsd":
		return InitRcd, nil
	case "windows":
		return InitWindowsSCM, nil
	default:
		return "", fmt.Errorf("service: unsupported GOOS %q for init-system detection", goos)
	}
}

// detectLinuxInit implements the Linux init-system selection order in AI.md.
func detectLinuxInit(fl FileLookup, pl PathLookup) (InitSystem, error) {
	return detectLinuxInitAt(fl, pl, "")
}

func detectLinuxInitAt(fl FileLookup, pl PathLookup, root string) (InitSystem, error) {
	if fl.Exists("/run/systemd/system") {
		return InitSystemd, nil
	}
	if fl.Exists("/sbin/openrc-run") && fl.Exists("/run/openrc") {
		return InitOpenRC, nil
	}
	if fl.Exists("/etc/runit") || available(pl, "sv") {
		return InitRunit, nil
	}
	if available(pl, "s6-svc") && s6SupervisorRunning(root) {
		return InitS6, nil
	}
	if fl.Exists("/etc/init.d") &&
		(available(pl, "update-rc.d") || available(pl, "chkconfig")) {
		return InitSysVinit, nil
	}
	return "", fmt.Errorf("service: no supported init system detected " +
		"(checked systemd, OpenRC, runit, s6, SysVinit)")
}

func s6SupervisorRunning(root string) bool {
	procDir := root + "/proc"
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		procPath := filepath.Join(procDir, entry.Name())
		data, err := os.ReadFile(filepath.Join(procPath, "cmdline"))
		if err == nil {
			args := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
			if len(args) > 0 && filepath.Base(args[0]) == "s6-svscan" {
				return true
			}
		}
		comm, err := os.ReadFile(filepath.Join(procPath, "comm"))
		if err == nil && strings.TrimSpace(string(comm)) == "s6-svscan" {
			return true
		}
	}
	return false
}

func supervisorScanDir(root, process string, fallback []string) string {
	procDir := root + "/proc"
	entries, err := os.ReadDir(procDir)
	if err == nil {
		for _, entry := range entries {
			if _, err := strconv.Atoi(entry.Name()); err != nil {
				continue
			}
			procPath := filepath.Join(procDir, entry.Name())
			data, err := os.ReadFile(filepath.Join(procPath, "cmdline"))
			if err != nil {
				comm, commErr := os.ReadFile(filepath.Join(procPath, "comm"))
				if commErr == nil && strings.TrimSpace(string(comm)) == process {
					break
				}
				continue
			}
			args := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
			if len(args) == 0 || filepath.Base(args[0]) != process {
				continue
			}
			found := false
			for _, arg := range args[1:] {
				if arg == "" || strings.HasPrefix(arg, "-") {
					continue
				}
				if filepath.IsAbs(arg) {
					return root + filepath.Clean(arg)
				}
				found = true
			}
			if !found {
				break
			}
		}
	}
	for _, path := range fallback {
		resolved := root + path
		if statExists(resolved) {
			return resolved
		}
	}
	return ""
}

// UnitPath returns the absolute install path(s) for name under init, or
// nil for init systems (runit) that install multiple files - see
// RunitPaths for that case. root is prepended for test isolation; pass ""
// in production so the path is absolute on the real filesystem.
func UnitPath(init InitSystem, root, name, plistName string) string {
	switch init {
	case InitSystemd:
		return root + "/etc/systemd/system/" + name + ".service"
	case InitOpenRC, InitSysVinit:
		return root + "/etc/init.d/" + name
	case InitRcd:
		return root + "/usr/local/etc/rc.d/" + name
	case InitS6:
		return root + "/etc/s6/sv/" + name + "/run"
	case InitLaunchd:
		return root + "/Library/LaunchDaemons/" + plistName + ".plist"
	default:
		return ""
	}
}

// S6Paths returns the service run script and logging run script paths.
func S6Paths(root, name string) (runScript, logRunScript string) {
	dir := root + "/etc/s6/sv/" + name
	return dir + "/run", dir + "/log/run"
}

// UserUnitPath returns a supported per-user service definition path.
func UserUnitPath(init InitSystem, root, home, name, plistName string) string {
	switch init {
	case InitSystemd:
		return root + home + "/.config/systemd/user/" + name + ".service"
	case InitLaunchd:
		return root + home + "/Library/LaunchAgents/" + plistName + ".plist"
	default:
		return ""
	}
}

// RunitPaths returns the run script and log/run script paths for the
// runit service directory /etc/sv/{name}/.
func RunitPaths(root, name string) (runScript, logRunScript string) {
	dir := root + "/etc/sv/" + name
	return dir + "/run", dir + "/log/run"
}
