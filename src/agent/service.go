package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/pidfile"
	svcmgr "github.com/webappsgo/redxt/src/svcmgr"
)

var agentPrivilegeLifecycleEnabled = true

func prepareAgentPrivileges(opts *Options, bindDHCPRelay bool) (agentDHCPRelaySockets, []error, error) {
	var sockets agentDHCPRelaySockets
	var bindErrors []error
	if !agentPrivilegeLifecycleEnabled || !bindDHCPRelay {
		return sockets, nil, nil
	}
	if runtime.GOOS == "windows" || !paths.StartedElevated() {
		dnsConfig, err := peekAgentDNSListenerConfig(ConfigPath(opts.Config))
		if err != nil {
			return sockets, nil, fmt.Errorf("read agent DNS listener settings: %w", err)
		}
		httpConfig, err := peekAgentHTTPListenerConfig(ConfigPath(opts.Config))
		if err != nil {
			return sockets, nil, fmt.Errorf("read agent HTTP listener settings: %w", err)
		}
		sockets, bindErrors = bindAgentDHCPRelaySockets(dnsConfig, httpConfig)
		return sockets, bindErrors, nil
	}
	resolved := paths.ResolveWith(paths.Overrides{Config: opts.Config, Data: opts.Data, Logs: opts.Log})
	resolved.ConfigFile = ConfigPath(opts.Config)
	resolved.LogFile = filepath.Join(resolved.Logs, "agent.log")
	resolved.PIDFile = filepath.Join(resolved.Data, "redxt-agent.pid")
	identity, err := svcmgr.EnsureSystemUser(runtime.GOOS, paths.InternalName(), resolved.Data,
		svcmgr.NewOSIDLookup(), svcmgr.NewOSFileLookup(), svcmgr.NewExecRunner())
	if err != nil {
		_ = sockets.Close()
		return agentDHCPRelaySockets{}, bindErrors, fmt.Errorf("prepare agent service identity: %w", err)
	}
	if err := paths.EnsureAll(resolved); err != nil {
		_ = sockets.Close()
		return agentDHCPRelaySockets{}, bindErrors, fmt.Errorf("prepare agent directories: %w", err)
	}
	if !pidfile.IsContainer() {
		if err := paths.EnsurePIDFile(resolved.PIDFile, paths.DirMode()); err != nil {
			_ = sockets.Close()
			return agentDHCPRelaySockets{}, bindErrors, fmt.Errorf("prepare agent PID directory: %w", err)
		}
	}
	if err := paths.RepairAllPermissions(resolved, paths.PermissionRepairOptions{}); err != nil {
		_ = sockets.Close()
		return agentDHCPRelaySockets{}, bindErrors, fmt.Errorf("repair agent path permissions: %w", err)
	}
	owned := []string{resolved.Config, resolved.Data, resolved.Cache, resolved.Logs, resolved.DB, resolved.SSL, resolved.Security}
	if !pidfile.IsContainer() {
		owned = append(owned, filepath.Dir(resolved.PIDFile))
	}
	if resolved.Backup != "" {
		owned = append(owned, resolved.Backup)
	}
	if err := svcmgr.ChownTree(owned, identity); err != nil {
		return agentDHCPRelaySockets{}, bindErrors, fmt.Errorf("set agent path ownership: %w", err)
	}
	dnsConfig, err := peekAgentDNSListenerConfig(resolved.ConfigFile)
	if err != nil {
		return agentDHCPRelaySockets{}, bindErrors, fmt.Errorf("read agent DNS listener settings: %w", err)
	}
	httpConfig, err := peekAgentHTTPListenerConfig(resolved.ConfigFile)
	if err != nil {
		return agentDHCPRelaySockets{}, bindErrors, fmt.Errorf("read agent HTTP listener settings: %w", err)
	}
	sockets, bindErrors = bindAgentDHCPRelaySockets(dnsConfig, httpConfig)
	if err := svcmgr.DropPrivileges(identity.UID, identity.GID); err != nil {
		_ = sockets.Close()
		return agentDHCPRelaySockets{}, bindErrors, fmt.Errorf("drop agent privileges: %w", err)
	}
	return sockets, bindErrors, nil
}

func runService(opts *Options, name string, io IO, lang string) int {
	if io.In == nil {
		io.In = os.Stdin
	}
	resolved := paths.ResolveWith(paths.Overrides{Config: opts.Config, Data: opts.Data, Logs: opts.Log})
	binary, err := os.Executable()
	if err != nil {
		_, _ = fmt.Fprintln(io.Err, i18n.TranslateFormat(lang, "agent_status.service_binary_resolve_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	ctx := svcmgr.Context{
		ProjectName: name, ProjectOrg: paths.ProjectOrg(), InternalOrg: paths.InternalOrg(),
		InternalName: paths.InternalName(), ServiceName: paths.ProjectName() + "-agent", KeepSystemUser: true,
		PreserveData: true, AppName: "redxt agent", BinaryPath: binary,
		ConfigDir: resolved.Config, DataDir: resolved.Data, CacheDir: resolved.Cache,
		LogDir: resolved.Logs, BackupDir: resolved.Backup,
		PIDFile: filepath.Join(resolved.Data, "redxt-agent.pid"),
	}
	manager := svcmgr.New(ctx, paths.IsPrivileged(), nil)
	manager.Confirm = func(string) bool {
		_, _ = fmt.Fprint(io.Out, i18n.Translate(lang, "agent_status.service_uninstall_confirm"))
		line, readErr := bufio.NewReader(io.In).ReadString('\n')
		if readErr != nil {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return true
		default:
			return false
		}
	}
	args := opts.ServiceArgs
	if len(args) > 1 {
		_, _ = fmt.Fprintln(io.Err, i18n.Translate(lang, "agent_status.service_action_count"))
		return 2
	}
	if len(args) == 0 {
		args = []string{opts.Service}
	}
	if err := manager.Dispatch(args, io.Out); err != nil {
		if strings.HasPrefix(err.Error(), "service: unknown subcommand") {
			action := ""
			if len(args) > 0 {
				action = args[0]
			}
			_, _ = fmt.Fprintln(io.Err, i18n.TranslateFormat(lang, "agent_status.service_action_unknown", map[string]string{"action": action}))
			return 2
		}
		_, _ = fmt.Fprintln(io.Err, i18n.TranslateFormat(lang, "agent_status.service_action_failed", map[string]string{"error": err.Error()}))
		return 1
	}
	return 0
}
