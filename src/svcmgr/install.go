package service

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/pidfile"
)

// unitFile is one file Install must write to disk.
type unitFile struct {
	Path       string
	Content    string
	Executable bool
}

var (
	ErrNoUserServiceAvailable         = errors.New("service: no per-user service manager is available")
	ErrSystemServiceRequiresElevation = errors.New("service: managing the system service requires administrator privileges")
)

// unitFiles returns the file(s) init requires, rendered from m.Ctx.
// InitWindowsSCM has none - the Windows Service Control Manager stores
// the service definition in the registry, not a file.
func (m *Manager) unitFiles(init InitSystem) []unitFile {
	name := m.Ctx.serviceName()
	plist := m.Ctx.plistName()
	path := UnitPath(init, m.Root, name, plist)
	if m.Ctx.UserService {
		path = UserUnitPath(init, m.Root, m.Ctx.UserHome, name, plist)
	}
	switch init {
	case InitSystemd:
		return []unitFile{{path, RenderSystemd(m.Ctx), false}}
	case InitOpenRC:
		return []unitFile{{UnitPath(init, m.Root, name, plist), RenderOpenRC(m.Ctx), true}}
	case InitSysVinit:
		return []unitFile{{UnitPath(init, m.Root, name, plist), RenderSysVinit(m.Ctx), true}}
	case InitRunit:
		run, logRun := RunitPaths(m.Root, name)
		return []unitFile{
			{run, RenderRunitRun(m.Ctx), true},
			{logRun, RenderRunitLogRun(m.Ctx), true},
		}
	case InitS6:
		run, logRun := S6Paths(m.Root, name)
		return []unitFile{
			{run, RenderS6Run(m.Ctx), true},
			{logRun, RenderS6LogRun(m.Ctx), true},
		}
	case InitRcd:
		return []unitFile{{UnitPath(init, m.Root, name, plist), RenderRcd(m.Ctx), true}}
	case InitLaunchd:
		return []unitFile{{path, RenderLaunchd(m.Ctx), false}}
	default:
		return nil
	}
}

// initCommands are the external commands that drive one init system's
// service lifecycle.
type initCommands struct {
	Start     []string
	Stop      []string
	Restart   []string
	Reload    []string
	Enable    []string
	Disable   []string
	IsEnabled []string
	Status    []string
}

// commandsFor builds the lifecycle commands for init, given the primary
// unit file path already resolved by unitFiles.
func (m *Manager) commandsFor(init InitSystem, unitPath string) initCommands {
	name := m.Ctx.serviceName()
	switch init {
	case InitSystemd:
		if m.Ctx.UserService {
			return initCommands{
				Start: []string{"systemctl", "--user", "start", name}, Stop: []string{"systemctl", "--user", "stop", name},
				Restart: []string{"systemctl", "--user", "restart", name}, Reload: []string{"systemctl", "--user", "reload", name},
				Enable: []string{"systemctl", "--user", "enable", name}, Disable: []string{"systemctl", "--user", "disable", name},
				IsEnabled: []string{"systemctl", "--user", "is-enabled", name},
			}
		}
		return initCommands{
			Start:     []string{"systemctl", "start", name},
			Stop:      []string{"systemctl", "stop", name},
			Restart:   []string{"systemctl", "restart", name},
			Reload:    []string{"systemctl", "reload", name},
			Enable:    []string{"systemctl", "enable", name},
			Disable:   []string{"systemctl", "disable", name},
			IsEnabled: []string{"systemctl", "is-enabled", name},
		}
	case InitOpenRC:
		return initCommands{
			Start:   []string{"rc-service", name, "start"},
			Stop:    []string{"rc-service", name, "stop"},
			Restart: []string{"rc-service", name, "restart"},
			// OpenRC has no dedicated reload action; restart stands in.
			Reload:    []string{"rc-service", name, "restart"},
			Enable:    []string{"rc-update", "add", name, "default"},
			Disable:   []string{"rc-update", "del", name, "default"},
			IsEnabled: []string{"rc-update", "show", "default"},
		}
	case InitSysVinit:
		return initCommands{
			Start:   []string{unitPath, "start"},
			Stop:    []string{unitPath, "stop"},
			Restart: []string{unitPath, "restart"},
			// The AI.md PART 25 SysVinit script only supports
			// start/stop/restart/status; restart stands in for reload.
			Reload:    []string{unitPath, "restart"},
			Enable:    []string{"update-rc.d", name, "defaults"},
			Disable:   []string{"update-rc.d", "-f", name, "remove"},
			IsEnabled: []string{"update-rc.d", name, "defaults"},
		}
	case InitRunit:
		svcDir := filepath.Dir(unitPath)
		scanDir := m.serviceScanDir(init)
		serviceLink := filepath.Join(scanDir, name)
		return initCommands{
			Start:     []string{"sv", "up", serviceLink},
			Stop:      []string{"sv", "down", serviceLink},
			Restart:   []string{"sv", "restart", serviceLink},
			Reload:    []string{"sv", "reload", serviceLink},
			Enable:    []string{"ln", "-sfn", svcDir, serviceLink},
			Disable:   []string{"rm", "-f", serviceLink},
			IsEnabled: []string{"test", "-L", serviceLink},
			Status:    []string{"sv", "status", serviceLink},
		}
	case InitS6:
		svcDir := filepath.Dir(unitPath)
		scanDir := m.serviceScanDir(init)
		serviceLink := filepath.Join(scanDir, name)
		return initCommands{
			Start:     []string{"s6-svc", "-u", serviceLink},
			Stop:      []string{"s6-svc", "-d", serviceLink},
			Restart:   []string{"s6-svc", "-r", serviceLink},
			Enable:    []string{"ln", "-sfn", svcDir, serviceLink},
			Disable:   []string{"rm", "-f", serviceLink},
			IsEnabled: []string{"test", "-L", serviceLink},
			Status:    []string{"s6-svstat", serviceLink},
		}
	case InitRcd:
		return initCommands{
			Start:     []string{"service", name, "start"},
			Stop:      []string{"service", name, "stop"},
			Restart:   []string{"service", name, "restart"},
			Reload:    []string{"service", name, "reload"},
			Enable:    []string{"sysrc", name + "_enable=YES"},
			Disable:   []string{"sysrc", name + "_enable=NO"},
			IsEnabled: []string{"sysrc", "-n", name + "_enable"},
		}
	case InitLaunchd:
		return initCommands{
			Start:     []string{"launchctl", "load", unitPath},
			Stop:      []string{"launchctl", "unload", unitPath},
			Enable:    []string{"launchctl", "load", unitPath},
			Disable:   []string{"launchctl", "unload", unitPath},
			IsEnabled: []string{"launchctl", "list", name},
		}
	default:
		return initCommands{}
	}
}

func (m *Manager) serviceScanDir(init InitSystem) string {
	switch init {
	case InitRunit:
		return supervisorScanDir(m.Root, "runsvdir", []string{"/var/service", "/etc/service", "/service"})
	case InitS6:
		return supervisorScanDir(m.Root, "s6-svscan", []string{"/run/service"})
	default:
		return ""
	}
}

func (m *Manager) userUnitPath(init InitSystem) string {
	if m.Ctx.UserHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		m.Ctx.UserHome = home
	}
	return UserUnitPath(init, m.Root, m.Ctx.UserHome, m.Ctx.serviceName(), m.Ctx.plistName())
}

func (m *Manager) selectExistingUserService(init InitSystem) bool {
	if m.Ctx.UserService {
		return true
	}
	if init == InitWindowsSCM {
		if _, err := m.Runner.Output("schtasks", "/Query", "/TN", m.Ctx.serviceName()); err == nil {
			m.Ctx.UserService = true
			return true
		}
		return false
	}
	path := m.userUnitPath(init)
	if path != "" && m.FileLU.Exists(path) {
		m.Ctx.UserService = true
		return true
	}
	return false
}

func (m *Manager) requireLifecycleTarget(init InitSystem) error {
	if m.Elevated || m.selectExistingUserService(init) {
		return nil
	}
	if m.FileLU.Exists(UnitPath(init, m.Root, m.Ctx.serviceName(), m.Ctx.plistName())) {
		return ErrSystemServiceRequiresElevation
	}
	if init == InitWindowsSCM {
		if status, err := winStatus(m.Ctx.serviceName()); err == nil && status.Installed {
			return ErrSystemServiceRequiresElevation
		}
		return fmt.Errorf("service: no per-user task %s is installed", m.Ctx.serviceName())
	}
	return fmt.Errorf("service: no per-user %s service is installed", m.Ctx.serviceName())
}

// writeUnitFiles writes every file in files to disk, creating parent
// directories as needed and marking scripts executable per AI.md PART 25.
func writeUnitFiles(files []unitFile) error {
	for _, f := range files {
		if err := os.MkdirAll(filepath.Dir(f.Path), 0o755); err != nil {
			return fmt.Errorf("service: creating %s: %w", filepath.Dir(f.Path), err)
		}
		mode := os.FileMode(0o644)
		if f.Executable {
			mode = 0o755
		}
		if err := os.WriteFile(f.Path, []byte(f.Content), mode); err != nil {
			return fmt.Errorf("service: writing %s: %w", f.Path, err)
		}
	}
	return nil
}

// Install prepares system resources for elevated installs, writes the
// service unit file(s), enables auto-start, and starts the service.
func (m *Manager) Install() error {
	init, err := m.detectInit()
	if err != nil {
		return err
	}

	if init == InitWindowsSCM {
		if m.Elevated {
			return winInstall(m.Ctx)
		}
		m.Ctx.UserService = true
		if err := m.prepareUserResources(); err != nil {
			return err
		}
		command := fmt.Sprintf("\"%s\"", m.Ctx.BinaryPath)
		if err := m.Runner.Run("schtasks", "/Create", "/SC", "ONLOGON", "/TN", m.Ctx.serviceName(), "/TR", command, "/F"); err != nil {
			return fmt.Errorf("service: creating per-user scheduled task: %w", err)
		}
		return nil
	}
	if m.Elevated {
		if err := m.prepareSystemResources(); err != nil {
			return err
		}
	} else {
		if init != InitSystemd && init != InitLaunchd {
			return ErrNoUserServiceAvailable
		}
		m.Ctx.UserService = true
		if m.Ctx.UserHome == "" {
			home, homeErr := os.UserHomeDir()
			if homeErr != nil {
				return fmt.Errorf("service: resolving user home: %w", homeErr)
			}
			m.Ctx.UserHome = home
		}
		if err := m.prepareUserResources(); err != nil {
			return err
		}
	}

	files := m.unitFiles(init)
	if len(files) == 0 {
		return fmt.Errorf("service: no unit files defined for init system %q", init)
	}
	if (init == InitRunit || init == InitS6) && m.serviceScanDir(init) == "" {
		return fmt.Errorf("service: could not resolve the active %s scan directory", init)
	}
	if err := writeUnitFiles(files); err != nil {
		return err
	}

	cmds := m.commandsFor(init, files[0].Path)
	if len(cmds.Enable) > 0 {
		if err := m.Runner.Run(cmds.Enable[0], cmds.Enable[1:]...); err != nil {
			return fmt.Errorf("service: enabling %s: %w", m.Ctx.serviceName(), err)
		}
	}
	if init == InitRunit {
		if err := waitForSupervisor(m.FileLU, filepath.Dir(files[0].Path)+"/supervise/ok"); err != nil {
			return err
		}
	}
	if init == InitS6 {
		if err := m.Runner.Run("s6-svscanctl", "-a", m.serviceScanDir(init)); err != nil {
			return fmt.Errorf("service: rescanning s6 service directory: %w", err)
		}
	}
	if err := m.Runner.Run(cmds.Start[0], cmds.Start[1:]...); err != nil {
		return fmt.Errorf("service: starting %s: %w", m.Ctx.serviceName(), err)
	}
	m.logf("info", "service: installed and started %s (%s)", m.Ctx.serviceName(), init)
	return nil
}

func waitForSupervisor(fileLU FileLookup, readyPath string) error {
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if fileLU.Exists(readyPath) {
			return nil
		}
		select {
		case <-deadline.C:
			return fmt.Errorf("service: runit did not create %s within 10 seconds", readyPath)
		case <-ticker.C:
		}
	}
}

func (m *Manager) prepareUserResources() error {
	for _, dir := range []string{m.Ctx.ConfigDir, m.Ctx.DataDir, m.Ctx.databaseDir(), m.Ctx.CacheDir, m.Ctx.LogDir, filepath.Dir(m.Ctx.PIDFile)} {
		if dir == "" || dir == "." {
			continue
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("service: creating user directory %s: %w", dir, err)
		}
	}
	if m.Ctx.BackupDir != "" {
		if err := os.MkdirAll(m.Ctx.BackupDir, 0o700); err != nil {
			return fmt.Errorf("service: creating user backup directory %s: %w", m.Ctx.BackupDir, err)
		}
	}
	return nil
}

func (m *Manager) prepareSystemResources() error {
	accounts := m.AccountLU
	if accounts == nil {
		accounts = NewOSAccountLookup()
	}
	identity, err := EnsureSystemUserWithLookup(m.GOOS, m.Ctx.InternalName, m.Ctx.DataDir, m.IDLU, m.FileLU, m.Runner, accounts)
	if err != nil {
		return err
	}
	pidDir := filepath.Dir(m.Ctx.PIDFile)
	owned := []string{m.Ctx.ConfigDir, m.Ctx.DataDir, m.Ctx.databaseDir(), m.Ctx.CacheDir, m.Ctx.LogDir}
	for _, dir := range owned {
		if dir == "" {
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("service: creating directory %s: %w", dir, err)
		}
	}
	if pidDir != "." && pidDir != "" {
		if err := os.MkdirAll(pidDir, 0o755); err != nil {
			return fmt.Errorf("service: creating PID directory %s: %w", pidDir, err)
		}
		owned = append(owned, pidDir)
	}
	if err := ChownTree(owned, identity); err != nil {
		return err
	}
	if m.Ctx.BackupDir != "" {
		if err := os.MkdirAll(m.Ctx.BackupDir, 0o755); err != nil {
			m.logf("warn", "service: could not prepare backup directory %s: %v", m.Ctx.BackupDir, err)
		} else if err := os.Chown(m.Ctx.BackupDir, identity.UID, identity.GID); err != nil {
			m.logf("warn", "service: could not set backup directory ownership %s: %v", m.Ctx.BackupDir, err)
		}
	}
	return nil
}

// uninstallConfirmPrompt is verbatim per AI.md PART 24 "Service Uninstall
// Logic".
const uninstallConfirmPrompt = "This will delete ALL data, configs, and the system user. Continue? [y/N]"

// UninstallResult carries the message Uninstall wants printed to the
// operator, matching AI.md PART 24's exact wording.
type UninstallResult struct {
	// Message is "Service uninstalled. Delete binary manually: rm {binary_path}"
	// on success.
	Message string
}

// ErrUninstallAborted is returned when the operator declines the
// destructive-action confirmation prompt.
var ErrUninstallAborted = errors.New("service: uninstall aborted by operator")

// Uninstall stops and disables the service, removes its unit file(s),
// deletes every data directory, and deletes the system user/group if this
// host has one named {internal_name}. It requires m.Confirm to return true
// for AI.md PART 24's confirmation prompt before doing anything
// destructive.
func (m *Manager) Uninstall() (UninstallResult, error) {
	init, err := m.detectInit()
	if err != nil {
		return UninstallResult{}, err
	}
	if !m.Elevated && !m.selectExistingUserService(init) {
		if init == InitWindowsSCM {
			if status, statusErr := winStatus(m.Ctx.serviceName()); statusErr == nil && status.Installed {
				return UninstallResult{}, ErrSystemServiceRequiresElevation
			}
		} else if m.FileLU.Exists(UnitPath(init, m.Root, m.Ctx.serviceName(), m.Ctx.plistName())) {
			return UninstallResult{}, ErrSystemServiceRequiresElevation
		}
	}
	confirm := m.Confirm
	if confirm == nil {
		confirm = defaultConfirm
	}
	if !confirm(uninstallConfirmPrompt) {
		return UninstallResult{}, ErrUninstallAborted
	}

	if init == InitWindowsSCM {
		var uninstallErr error
		if m.Ctx.UserService {
			uninstallErr = m.Runner.Run("schtasks", "/Delete", "/TN", m.Ctx.serviceName(), "/F")
		} else {
			uninstallErr = winUninstall(m.Ctx)
		}
		if uninstallErr != nil {
			return UninstallResult{}, uninstallErr
		}
	} else {
		files := m.unitFiles(init)
		if len(files) > 0 {
			cmds := m.commandsFor(init, files[0].Path)
			// Stop/disable failures are not fatal - the service may
			// already be stopped or the unit file already gone.
			if len(cmds.Stop) > 0 {
				_ = m.Runner.Run(cmds.Stop[0], cmds.Stop[1:]...)
			}
			if len(cmds.Disable) > 0 {
				_ = m.Runner.Run(cmds.Disable[0], cmds.Disable[1:]...)
			}
		}
		for _, f := range files {
			if err := os.RemoveAll(f.Path); err != nil && !os.IsNotExist(err) {
				return UninstallResult{}, fmt.Errorf("service: removing %s: %w", f.Path, err)
			}
		}
		if init == InitRunit {
			_ = os.RemoveAll(filepath.Dir(files[0].Path))
		}
		if init == InitS6 {
			_ = os.RemoveAll(filepath.Dir(files[0].Path))
			if scanDir := m.serviceScanDir(init); scanDir != "" {
				_ = m.Runner.Run("s6-svscanctl", "-a", scanDir)
			}
		}
	}

	if !m.Ctx.PreserveData {
		for _, dir := range []string{m.Ctx.ConfigDir, m.Ctx.DataDir, m.Ctx.databaseDir(), m.Ctx.CacheDir, m.Ctx.LogDir, m.Ctx.BackupDir} {
			if dir == "" {
				continue
			}
			if err := os.RemoveAll(dir); err != nil {
				return UninstallResult{}, fmt.Errorf("service: removing %s: %w", dir, err)
			}
		}
	}
	if m.Ctx.PIDFile != "" {
		if err := os.Remove(m.Ctx.PIDFile); err != nil && !os.IsNotExist(err) {
			return UninstallResult{}, fmt.Errorf("service: removing %s: %w", m.Ctx.PIDFile, err)
		}
	}
	if !m.Ctx.UserService && !m.Ctx.KeepSystemUser {
		if err := m.deleteSystemUser(); err != nil {
			m.logf("warn", "service: deleting system user %s: %v", m.Ctx.serviceName(), err)
		}
	}

	return UninstallResult{
		Message: fmt.Sprintf("Service uninstalled. Delete binary manually: rm %s", m.Ctx.BinaryPath),
	}, nil
}

// deleteSystemUser removes the {internal_name} system user/group, if one
// exists. redxt is the only owner of an account named {internal_name}, so
// existence is treated as "created by server" per AI.md PART 24's
// "Delete system user and group (if created by server)" step. Windows'
// Virtual Service Account is auto-managed and needs no deletion.
func (m *Manager) deleteSystemUser() error {
	if m.GOOS == "windows" {
		return nil
	}
	name := m.Ctx.InternalName
	if _, err := user.Lookup(name); err != nil {
		return nil
	}
	var commands [][]string
	switch m.GOOS {
	case "linux":
		commands = [][]string{{"userdel", name}, {"groupdel", name}}
	case "darwin":
		commands = [][]string{{"dscl", ".", "-delete", "/Users/" + name}, {"dscl", ".", "-delete", "/Groups/" + name}}
	case "freebsd", "openbsd", "netbsd":
		commands = [][]string{{"pw", "userdel", "-n", name}, {"pw", "groupdel", "-n", name}}
	default:
		return fmt.Errorf("service: unsupported GOOS %q for system user deletion", m.GOOS)
	}
	return RunAll(m.Runner, commands)
}

// Disable stops the service and removes it from auto-start, keeping the
// unit file, all data, and the system user in place.
func (m *Manager) Disable() error {
	init, err := m.detectInit()
	if err != nil {
		return err
	}
	if err := m.requireLifecycleTarget(init); err != nil {
		return err
	}
	if init == InitWindowsSCM {
		if m.Ctx.UserService {
			if err := m.Runner.Run("schtasks", "/Change", "/TN", m.Ctx.serviceName(), "/DISABLE"); err != nil {
				return err
			}
			_ = m.Runner.Run("schtasks", "/End", "/TN", m.Ctx.serviceName())
			return nil
		}
		return winStop(m.Ctx.serviceName())
	}
	files := m.unitFiles(init)
	if len(files) == 0 {
		return fmt.Errorf("service: no unit files defined for init system %q", init)
	}
	cmds := m.commandsFor(init, files[0].Path)
	if err := m.Runner.Run(cmds.Stop[0], cmds.Stop[1:]...); err != nil {
		return fmt.Errorf("service: stopping %s: %w", m.Ctx.serviceName(), err)
	}
	if len(cmds.Disable) > 0 {
		if err := m.Runner.Run(cmds.Disable[0], cmds.Disable[1:]...); err != nil {
			return fmt.Errorf("service: disabling %s: %w", m.Ctx.serviceName(), err)
		}
	}
	if init == InitS6 {
		if err := m.Runner.Run("s6-svscanctl", "-a", m.serviceScanDir(init)); err != nil {
			return fmt.Errorf("service: rescanning s6 service directory: %w", err)
		}
	}
	return nil
}

// Start starts the service via the detected init system.
func (m *Manager) Start() error { return m.runLifecycle("start") }

// Stop stops the service via the detected init system.
func (m *Manager) Stop() error { return m.runLifecycle("stop") }

// Restart restarts the service via the detected init system.
func (m *Manager) Restart() error { return m.runLifecycle("restart") }

// Reload asks the service to reload its configuration without a full
// restart, via the detected init system.
func (m *Manager) Reload() error { return m.runLifecycle("reload") }

// runLifecycle dispatches one of start/stop/restart/reload to the
// detected init system.
func (m *Manager) runLifecycle(action string) error {
	init, err := m.detectInit()
	if err != nil {
		return err
	}
	if err := m.requireLifecycleTarget(init); err != nil {
		return err
	}
	if init == InitWindowsSCM {
		if m.Ctx.UserService {
			if action == "restart" || action == "reload" {
				_ = m.Runner.Run("schtasks", "/End", "/TN", m.Ctx.serviceName())
				return m.Runner.Run("schtasks", "/Run", "/TN", m.Ctx.serviceName())
			}
			command := "/Run"
			if action == "stop" {
				command = "/End"
			}
			return m.Runner.Run("schtasks", command, "/TN", m.Ctx.serviceName())
		}
		switch action {
		case "start":
			return winStart(m.Ctx.serviceName())
		case "stop":
			return winStop(m.Ctx.serviceName())
		case "restart":
			if err := winStop(m.Ctx.serviceName()); err != nil {
				return err
			}
			return winStart(m.Ctx.serviceName())
		case "reload":
			// The Windows SCM has no reload signal; restart stands in.
			if err := winStop(m.Ctx.serviceName()); err != nil {
				return err
			}
			return winStart(m.Ctx.serviceName())
		}
	}

	files := m.unitFiles(init)
	if len(files) == 0 {
		return fmt.Errorf("service: no unit files defined for init system %q", init)
	}
	cmds := m.commandsFor(init, files[0].Path)

	var cmd []string
	switch action {
	case "start":
		cmd = cmds.Start
	case "stop":
		cmd = cmds.Stop
	case "restart":
		cmd = cmds.Restart
		if len(cmd) == 0 {
			// launchd has no restart verb; unload then load.
			if err := m.Runner.Run(cmds.Stop[0], cmds.Stop[1:]...); err != nil {
				return err
			}
			cmd = cmds.Start
		}
	case "reload":
		cmd = cmds.Reload
		if len(cmd) == 0 {
			cmd = cmds.Restart
		}
		if len(cmd) == 0 {
			if err := m.Runner.Run(cmds.Stop[0], cmds.Stop[1:]...); err != nil {
				return err
			}
			cmd = cmds.Start
		}
	default:
		return fmt.Errorf("service: unknown lifecycle action %q", action)
	}
	if err := m.Runner.Run(cmd[0], cmd[1:]...); err != nil {
		return fmt.Errorf("service: %s %s: %w", action, m.Ctx.serviceName(), err)
	}
	return nil
}

// Status reports whether the service is installed, running, and set to
// auto-start, reading the running PID from m.Ctx.PIDFile via
// src/pidfile - the same file redxt itself writes on startup.
func (m *Manager) Status() (Status, error) {
	init, err := m.detectInit()
	if err != nil {
		return Status{}, err
	}
	if init == InitWindowsSCM {
		if !m.Elevated && m.selectExistingUserService(init) {
			output, err := m.Runner.Output("schtasks", "/Query", "/TN", m.Ctx.serviceName(), "/FO", "LIST", "/V")
			if err != nil {
				return Status{}, err
			}
			return Status{Installed: true, AutoStart: true, Running: strings.Contains(strings.ToLower(string(output)), "running")}, nil
		}
		return winStatus(m.Ctx.serviceName())
	}
	if !m.Elevated {
		m.selectExistingUserService(init)
	}

	files := m.unitFiles(init)
	installed := len(files) > 0
	for _, f := range files {
		if !m.FileLU.Exists(f.Path) {
			installed = false
			break
		}
	}

	running, pid := false, 0
	if m.Ctx.PIDFile != "" {
		if isRunning, foundPID, err := pidfile.Check(m.Ctx.PIDFile); err == nil {
			running, pid = isRunning, foundPID
		}
	}
	if installed && len(files) > 0 {
		cmds := m.commandsFor(init, files[0].Path)
		if len(cmds.Status) > 0 {
			if init == InitS6 {
				status, statusErr := m.Runner.Output(cmds.Status[0], cmds.Status[1:]...)
				running = statusErr == nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(string(status))), "up ")
			} else {
				running = m.Runner.Run(cmds.Status[0], cmds.Status[1:]...) == nil
			}
		}
	}

	autoStart := false
	if installed && len(files) > 0 {
		cmds := m.commandsFor(init, files[0].Path)
		if len(cmds.IsEnabled) > 0 {
			if err := m.Runner.Run(cmds.IsEnabled[0], cmds.IsEnabled[1:]...); err == nil {
				autoStart = true
			}
		}
	}

	return Status{Installed: installed, Running: running, AutoStart: autoStart, PID: pid}, nil
}
