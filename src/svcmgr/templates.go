package service

import (
	"html"
	"path/filepath"
	"strings"
)

// systemdTemplate is verbatim per AI.md PART 25 "Service Templates" >
// systemd (Linux).
const systemdTemplate = `[Unit]
Description={project_name} service
Documentation=https://{project_org}.github.io/{project_name}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/{project_name}
Restart=on-failure
# Exit code 75 after a staged update is a failure exit, so on-failure restarts the service (as root, which applies the update)
RestartSec=5
StandardOutput=journal
StandardError=journal

# Security hardening (binary drops privileges after port binding)
# true: /usr and /boot are read-only; /etc stays writable so the binary can rewrite its config and run groupadd/useradd
# Those commands write /etc/passwd, group, shadow, gshadow and their locks.
# NEVER tighten this to full or strict: both make /etc read-only, account creation fails and the privilege drop cannot happen
ProtectSystem=true
ProtectHome=yes
PrivateTmp=yes
# Complete writable set: config, data (which holds {db_dir} and the fallback backup dir), cache, log, the per-service PID directory and the system backup dir.
# A leading "-" makes a path OPTIONAL, so a path that does not exist yet never fails the namespace setup.
# ExecStartPre runs with the "+" prefix (full privileges, OUTSIDE the sandbox) and creates the missing directories BEFORE the sandbox applies.
# A project whose effective config moves {db_dir} or {backup_dir} elsewhere gets that path added here by the service installer, in the same "-" form.
ExecStartPre=+/usr/bin/install -d -m 0755 {config_dir} {data_dir} {db_dir} {cache_dir} {systemd_log_dir} {pid_dir} {backup_dir}
ReadWritePaths={config_rw}
ReadWritePaths={data_rw}
ReadWritePaths={db_rw}
ReadWritePaths={cache_rw}
ReadWritePaths={log_rw}
ReadWritePaths={pid_rw}
ReadWritePaths={backup_rw}
ReadWritePaths=-/usr/local/bin

[Install]
WantedBy=multi-user.target
`

const systemdUserTemplate = `[Unit]
Description={project_name} service
Documentation=https://{project_org}.github.io/{project_name}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={binary_path}
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=default.target
`

// openrcTemplate is verbatim per AI.md PART 25 "Service Templates" >
// OpenRC (Alpine, Gentoo, Devuan). Built by concatenation because the
// comment line embeds literal backticks, which a backtick-delimited raw
// string cannot contain.
const openrcTemplate = `#!/sbin/openrc-run
# Service identity comes from {internal_name} so config_dir/data_dir paths stay
# stable across binary renames (see PART 0 → "Why ` + "`" + `{internal_name}` + "`" + ` exists separately from ` + "`" + `{project_name}` + "`" + `").

name="{service_name}"
description="{app_name}"
# actual binary (may differ from {internal_name} after rename)
command="/usr/local/bin/{project_name}"
command_args=""
# No command_user: the service starts as root so the binary can bind privileged ports, then drops to
# {internal_name}:{internal_name} in-process (PART 8). start_pre creates the pid and log directories.
# This is OpenRC's supervisor PID file, separate from the server's own PID file.
pidfile="/var/run/{internal_org}-{service_name}.pid"
command_background=true
output_log="/var/log/{internal_org}/{internal_name}/server.log"
error_log="/var/log/{internal_org}/{internal_name}/error.log"

depend() {
    need net
    after firewall
    use dns logger
}

start_pre() {
    checkpath -d -m 0755 /var/run/{internal_org}
    checkpath -d -m 0755 /var/log/{internal_org}
    checkpath -d -m 0755 -o {internal_name}:{internal_name} /var/run/{internal_org}/{internal_name}
    checkpath -d -m 0755 -o {internal_name}:{internal_name} /var/log/{internal_org}/{internal_name}
}
`

// sysvinitTemplate is verbatim per AI.md PART 25 "Service Templates" >
// SysVinit (legacy Linux, init.d).
const sysvinitTemplate = `#!/bin/sh
### BEGIN INIT INFO
# Provides:          {service_name}
# Required-Start:    $network $remote_fs $syslog
# Required-Stop:     $network $remote_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: {app_name}
# Description:       {app_name} daemon
### END INIT INFO

NAME={service_name}
DAEMON=/usr/local/bin/{project_name}
DAEMON_USER={internal_name}
# Supervisor pid file, separate from the server's own PID file.
PIDFILE=/var/run/{internal_org}-{service_name}.pid
LOGFILE=/var/log/{internal_org}/{internal_name}/server.log

case "$1" in
    start)
        echo "Starting $NAME..."
        mkdir -p $(dirname $LOGFILE)
        chown -R $DAEMON_USER:$DAEMON_USER $(dirname $LOGFILE)
        start-stop-daemon --start --quiet --background --make-pidfile \
            --pidfile $PIDFILE --exec $DAEMON \
            --no-close >> $LOGFILE 2>&1
        ;;
    stop)
        echo "Stopping $NAME..."
        start-stop-daemon --stop --quiet --pidfile $PIDFILE --retry 30
        rm -f $PIDFILE
        ;;
    restart)
        $0 stop
        sleep 1
        $0 start
        ;;
    status)
        if [ -f $PIDFILE ] && kill -0 $(cat $PIDFILE) 2>/dev/null; then
            echo "$NAME is running (pid $(cat $PIDFILE))"
            exit 0
        else
            echo "$NAME is stopped"
            exit 3
        fi
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}"
        exit 2
        ;;
esac
exit 0
`

// runitRunTemplate is verbatim per AI.md PART 25 "Service Templates" >
// runit (Linux) "run script".
const runitRunTemplate = `#!/bin/sh
exec /usr/local/bin/{project_name} 2>&1
`

// runitLogRunTemplate is verbatim per AI.md PART 25 "Service Templates" >
// runit (Linux) "log/run script".
const runitLogRunTemplate = `#!/bin/sh
exec svlogd -tt /var/log/{internal_org}/{internal_name}
`

const s6RunTemplate = `#!/bin/sh
exec /usr/local/bin/{project_name} 2>&1
`

const s6LogRunTemplate = `#!/bin/sh
exec s6-log n10 s1000000 /var/log/{internal_org}/{internal_name}
`

// rcdTemplate is verbatim per AI.md PART 25 "Service Templates" >
// rc.d (FreeBSD).
const rcdTemplate = `#!/bin/sh

# PROVIDE: {service_name}
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="{service_name}"
rcvar="{service_name}_enable"
pidfile="/var/run/{internal_org}-{service_name}.pid"
command="/usr/sbin/daemon"
command_args="-P ${pidfile} -r -f /usr/local/bin/{project_name}"
start_precmd="{service_name}_prestart"

{service_name}_prestart()
{
    install -d -m 0755 /var/run/{internal_org}/{internal_name} /var/log/{internal_org}/{internal_name}
}

load_rc_config $name
run_rc_command "$1"
`

// launchdTemplate is verbatim per AI.md PART 25 "Service Templates" >
// launchd (macOS).
const launchdTemplate = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{plist_name}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{binary_path}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log_dir}/stdout.log</string>
    <key>StandardErrorPath</key>
    <string>{log_dir}/stderr.log</string>
</dict>
</plist>
`

// render substitutes every {placeholder} in tpl with the matching Context
// field. Placeholders are matched literally (no text/template parsing), so
// shell variables like $NAME or $PIDFILE in the sysvinit/OpenRC/rc.d
// templates are left untouched.
func render(tpl string, c Context) string {
	configDir := c.servicePath(c.ConfigDir, "/etc")
	dataDir := c.servicePath(c.DataDir, "/var/lib")
	dbDir := c.databaseDir()
	if dbDir == "" {
		dbDir = filepath.Join(dataDir, "db")
	}
	cacheDir := c.servicePath(c.CacheDir, "/var/cache")
	logDir := c.servicePath(c.LogDir, "/var/log")
	pidDir := filepath.Dir(c.PIDFile)
	if c.PIDFile == "" {
		pidDir = "/var/run/" + c.InternalOrg + "/" + c.InternalName
	}
	backupDir := c.servicePath(c.BackupDir, "/mnt/Backups")
	replacer := strings.NewReplacer(
		"{project_name}", c.ProjectName,
		"{project_org}", c.ProjectOrg,
		"{internal_org}", c.InternalOrg,
		"{internal_name}", c.InternalName,
		"{service_name}", c.serviceName(),
		"{app_name}", c.appName(),
		"{plist_name}", c.plistName(),
		"{binary_path}", c.BinaryPath,
		"{config_dir}", systemdArg(configDir),
		"{data_dir}", systemdArg(dataDir),
		"{db_dir}", systemdArg(dbDir),
		"{cache_dir}", systemdArg(cacheDir),
		"{systemd_log_dir}", systemdArg(logDir),
		"{log_dir}", html.EscapeString(logDir),
		"{pid_dir}", systemdArg(pidDir),
		"{backup_dir}", systemdArg(backupDir),
		"{config_rw}", systemdArg("-"+configDir),
		"{data_rw}", systemdArg("-"+dataDir),
		"{db_rw}", systemdArg("-"+dbDir),
		"{cache_rw}", systemdArg("-"+cacheDir),
		"{log_rw}", systemdArg("-"+logDir),
		"{pid_rw}", systemdArg("-"+pidDir),
		"{backup_rw}", systemdArg("-"+backupDir),
	)
	return replacer.Replace(tpl)
}

func (c Context) servicePath(value, base string) string {
	if value != "" {
		return filepath.Clean(value)
	}
	return filepath.Join(base, c.InternalOrg, c.InternalName)
}

func systemdArg(value string) string {
	if !strings.ContainsAny(value, " \t\"\\%$") {
		return value
	}
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\"", "\\\"")
	value = strings.ReplaceAll(value, "%", "%%")
	value = strings.ReplaceAll(value, "$", "$$")
	return "\"" + value + "\""
}

// RenderSystemd renders the systemd unit file for c.
func RenderSystemd(c Context) string {
	if c.UserService {
		return render(systemdUserTemplate, c)
	}
	return render(systemdTemplate, c)
}

// RenderOpenRC renders the OpenRC init script for c.
func RenderOpenRC(c Context) string { return render(openrcTemplate, c) }

// RenderSysVinit renders the SysVinit init script for c.
func RenderSysVinit(c Context) string { return render(sysvinitTemplate, c) }

// RenderRunitRun renders runit's run script for c.
func RenderRunitRun(c Context) string { return render(runitRunTemplate, c) }

// RenderRunitLogRun renders runit's log/run script for c.
func RenderRunitLogRun(c Context) string { return render(runitLogRunTemplate, c) }

// RenderS6Run renders the main s6 service script.
func RenderS6Run(c Context) string { return render(s6RunTemplate, c) }

// RenderS6LogRun renders the s6 logging service script.
func RenderS6LogRun(c Context) string { return render(s6LogRunTemplate, c) }

// RenderRcd renders the FreeBSD rc.d script for c.
func RenderRcd(c Context) string { return render(rcdTemplate, c) }

// RenderLaunchd renders the launchd plist for c.
func RenderLaunchd(c Context) string { return render(launchdTemplate, c) }
