//go:build windows

package service

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	apppaths "github.com/webappsgo/redxt/src/paths"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// init wires the winInstall/winUninstall/winStart/winStop/winStatus
// package-level seams (declared in windows.go) to their real
// implementations. It only runs when built for GOOS=windows, since
// golang.org/x/sys/windows/svc/mgr only compiles on that platform.
func init() {
	winInstall = doWindowsInstall
	winUninstall = doWindowsUninstall
	winStart = doWindowsStart
	winStop = doWindowsStop
	winStatus = doWindowsStatus
}

// doWindowsInstall creates or updates the service to use its Virtual Service
// Account, then starts it. AI.md PART 24 "Go Implementation (Windows)".
func doWindowsInstall(ctx Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connecting to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ctx.serviceName())
	if err == nil {
		if err := stopWindowsService(s); err != nil {
			s.Close()
			return fmt.Errorf("service: stopping service %s before update: %w", ctx.serviceName(), err)
		}
		cfg, configErr := s.Config()
		if configErr != nil {
			s.Close()
			return fmt.Errorf("service: reading config for service %s: %w", ctx.serviceName(), configErr)
		}
		cfg.BinaryPathName = ctx.BinaryPath
		cfg.DisplayName = ctx.ProjectName
		cfg.Description = ctx.ProjectName + " service"
		cfg.StartType = mgr.StartAutomatic
		cfg.ServiceStartName = "NT SERVICE\\" + ctx.serviceName()
		cfg.Password = ""
		cfg.SidType = windows.SERVICE_SID_TYPE_UNRESTRICTED
		if err := s.UpdateConfig(cfg); err != nil {
			s.Close()
			return fmt.Errorf("service: updating service %s: %w", ctx.serviceName(), err)
		}
	} else {
		s, err = m.CreateService(ctx.serviceName(), ctx.BinaryPath, mgr.Config{
			DisplayName:      ctx.ProjectName,
			Description:      ctx.ProjectName + " service",
			StartType:        mgr.StartAutomatic,
			ServiceStartName: "NT SERVICE\\" + ctx.serviceName(),
			SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
		})
		if err != nil {
			return fmt.Errorf("service: creating service %s: %w", ctx.serviceName(), err)
		}
	}
	defer s.Close()
	if err := prepareWindowsServicePaths(ctx); err != nil {
		return err
	}

	if err := s.Start(); err != nil {
		return fmt.Errorf("service: starting service %s: %w", ctx.serviceName(), err)
	}
	return nil
}

func prepareWindowsServicePaths(ctx Context) error {
	dbDir := ctx.databaseDir()
	if dbDir == "" {
		dbDir = filepath.Join(ctx.ConfigDir, "db")
	}
	p := apppaths.Paths{
		Config: ctx.ConfigDir, ConfigFile: filepath.Join(ctx.ConfigDir, "server.yml"),
		Data: ctx.DataDir, Cache: ctx.CacheDir, Logs: ctx.LogDir, Backup: ctx.BackupDir,
		PIDFile: ctx.PIDFile, SSL: filepath.Join(ctx.ConfigDir, "ssl"),
		Security: filepath.Join(ctx.DataDir, "security"), DB: dbDir,
	}
	if err := apppaths.EnsureAll(p); err != nil {
		return fmt.Errorf("service: preparing Windows application directories: %w", err)
	}
	directories := []string{p.Config, p.Data, p.Cache, p.Logs, p.Backup, p.DB}
	if p.PIDFile != "" {
		directories = append(directories, filepath.Dir(p.PIDFile))
	}
	systemDirectory, err := windows.GetSystemDirectory()
	if err != nil {
		return fmt.Errorf("service: resolving Windows system directory: %w", err)
	}
	icacls := filepath.Join(systemDirectory, "icacls.exe")
	ctxTimeout, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, directory := range directories {
		if directory == "" {
			continue
		}
		command := exec.CommandContext(ctxTimeout, icacls, directory, "/grant:r", "NT SERVICE\\"+ctx.InternalName+":(OI)(CI)F")
		if output, err := command.CombinedOutput(); err != nil {
			return fmt.Errorf("service: granting VSA access to %s: %w: %s", directory, err, strings.TrimSpace(string(output)))
		}
	}
	if err := apppaths.RepairAllPermissions(p, apppaths.PermissionRepairOptions{}); err != nil {
		return fmt.Errorf("service: protecting Windows private paths: %w", err)
	}
	return nil
}

func stopWindowsService(service *mgr.Service) error {
	status, err := service.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Running {
		return nil
	}
	status, err = service.Control(svc.Stop)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 30 && status.State != svc.Stopped; attempt++ {
		time.Sleep(time.Second)
		status, err = service.Query()
		if err != nil {
			return err
		}
	}
	if status.State != svc.Stopped {
		return fmt.Errorf("service did not stop before timeout")
	}
	return nil
}

// doWindowsUninstall stops and deletes the Windows service.
func doWindowsUninstall(ctx Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connecting to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ctx.serviceName())
	if err != nil {
		return fmt.Errorf("service: opening service %s: %w", ctx.serviceName(), err)
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	if err := s.Delete(); err != nil {
		return fmt.Errorf("service: deleting service %s: %w", ctx.serviceName(), err)
	}
	return nil
}

// doWindowsStart starts the named Windows service.
func doWindowsStart(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connecting to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("service: opening service %s: %w", name, err)
	}
	defer s.Close()

	if err := s.Start(); err != nil {
		return fmt.Errorf("service: starting service %s: %w", name, err)
	}
	return nil
}

// doWindowsStop stops the named Windows service and waits briefly for it
// to leave the Running state.
func doWindowsStop(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service: connecting to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("service: opening service %s: %w", name, err)
	}
	defer s.Close()

	status, err := s.Control(svc.Stop)
	if err != nil {
		return fmt.Errorf("service: stopping service %s: %w", name, err)
	}
	for i := 0; i < 30 && status.State != svc.Stopped; i++ {
		time.Sleep(time.Second)
		status, err = s.Query()
		if err != nil {
			return fmt.Errorf("service: querying service %s: %w", name, err)
		}
	}
	return nil
}

// doWindowsStatus reports whether the named Windows service is installed,
// running, and set to auto-start.
func doWindowsStatus(name string) (Status, error) {
	m, err := mgr.Connect()
	if err != nil {
		return Status{}, fmt.Errorf("service: connecting to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		// ERROR_SERVICE_DOES_NOT_EXIST - not installed, not an error.
		return Status{}, nil
	}
	defer s.Close()

	status, err := s.Query()
	if err != nil {
		return Status{}, fmt.Errorf("service: querying service %s: %w", name, err)
	}
	cfg, err := s.Config()
	if err != nil {
		return Status{}, fmt.Errorf("service: reading config for service %s: %w", name, err)
	}

	return Status{
		Installed: true,
		Running:   status.State == svc.Running,
		AutoStart: cfg.StartType == mgr.StartAutomatic,
		PID:       int(status.ProcessId),
	}, nil
}
