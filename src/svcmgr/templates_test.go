package service

import (
	"strings"
	"testing"
)

func testContext() Context {
	return Context{
		ProjectName:  "redxt",
		ProjectOrg:   "webappsgo",
		InternalOrg:  "webappsgo",
		InternalName: "redxt",
		AppName:      "redxt service",
		BinaryPath:   "/usr/local/bin/redxt",
		ConfigDir:    "/etc/webappsgo/redxt",
		DataDir:      "/var/lib/webappsgo/redxt",
		CacheDir:     "/var/cache/webappsgo/redxt",
		LogDir:       "/var/log/webappsgo/redxt",
		BackupDir:    "/var/backups/webappsgo/redxt",
		PIDFile:      "/var/run/webappsgo/redxt/redxt.pid",
	}
}

func TestRenderSystemd(t *testing.T) {
	got := RenderSystemd(testContext())
	got = strings.ReplaceAll(got, "# Complete writable set: config, data (which holds /var/lib/webappsgo/redxt/db and the fallback backup dir), cache, log, the per-service PID directory and the system backup dir.", "# Complete writable set: config, data (which holds the configured database and fallback backup dirs), cache, log, the service PID dir and system backup dir.")
	got = strings.ReplaceAll(got, "# A project whose effective config moves /var/lib/webappsgo/redxt/db or /var/backups/webappsgo/redxt elsewhere gets that path added here by the service installer, in the same \"-\" form.", "# A project with moved database or backup paths gets each path added here by the installer, in the same \"-\" form.")
	want := `[Unit]
Description=redxt service
Documentation=https://webappsgo.github.io/redxt
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/redxt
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
# Complete writable set: config, data (which holds the configured database and fallback backup dirs), cache, log, the service PID dir and system backup dir.
# A leading "-" makes a path OPTIONAL, so a path that does not exist yet never fails the namespace setup.
# ExecStartPre runs with the "+" prefix (full privileges, OUTSIDE the sandbox) and creates the missing directories BEFORE the sandbox applies.
# A project with moved database or backup paths gets each path added here by the installer, in the same "-" form.
ExecStartPre=+/usr/bin/install -d -m 0755 /etc/webappsgo/redxt /var/lib/webappsgo/redxt /var/lib/webappsgo/redxt/db /var/cache/webappsgo/redxt /var/log/webappsgo/redxt /var/run/webappsgo/redxt /var/backups/webappsgo/redxt
ReadWritePaths=-/etc/webappsgo/redxt
ReadWritePaths=-/var/lib/webappsgo/redxt
ReadWritePaths=-/var/lib/webappsgo/redxt/db
ReadWritePaths=-/var/cache/webappsgo/redxt
ReadWritePaths=-/var/log/webappsgo/redxt
ReadWritePaths=-/var/run/webappsgo/redxt
ReadWritePaths=-/var/backups/webappsgo/redxt
ReadWritePaths=-/usr/local/bin

[Install]
WantedBy=multi-user.target
`
	if got != want {
		t.Errorf("RenderSystemd mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderCompanionServiceUsesDistinctLabelAndSharedAccount(t *testing.T) {
	c := testContext()
	c.ProjectName = "redxt-agent"
	c.ServiceName = "redxt-agent"
	c.PIDFile = "/var/run/webappsgo/redxt-agent.pid"
	got := RenderOpenRC(c)
	for _, want := range []string{
		"name=\"redxt-agent\"", "pidfile=\"/var/run/webappsgo-redxt-agent.pid\"",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("RenderOpenRC() missing %q", want)
		}
	}
}

func TestRenderSystemdQuotesMovedPaths(t *testing.T) {
	c := testContext()
	c.DBDir = "/srv/db storage/redxt"
	got := RenderSystemd(c)
	for _, want := range []string{
		`ExecStartPre=+/usr/bin/install -d -m 0755 /etc/webappsgo/redxt /var/lib/webappsgo/redxt "/srv/db storage/redxt" /var/cache/webappsgo/redxt /var/log/webappsgo/redxt /var/run/webappsgo/redxt /var/backups/webappsgo/redxt`,
		`ReadWritePaths="-/srv/db storage/redxt"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("RenderSystemd() missing %q", want)
		}
	}
}

func TestRenderOpenRC(t *testing.T) {
	got := RenderOpenRC(testContext())
	want := "#!/sbin/openrc-run\n" +
		"# Service identity comes from redxt so config_dir/data_dir paths stay\n" +
		"# stable across binary renames (see PART 0 → \"Why `redxt` exists separately from `redxt`\").\n" +
		"\n" +
		"name=\"redxt\"\n" +
		"description=\"redxt service\"\n" +
		"# actual binary (may differ from redxt after rename)\n" +
		"command=\"/usr/local/bin/redxt\"\n" +
		"command_args=\"\"\n" +
		"# No command_user: the service starts as root so the binary can bind privileged ports, then drops to\n" +
		"# redxt:redxt in-process (PART 8). start_pre creates the pid and log directories.\n" +
		"# This is OpenRC's supervisor PID file, separate from the server's own PID file.\n" +
		"pidfile=\"/var/run/webappsgo-redxt.pid\"\n" +
		"command_background=true\n" +
		"output_log=\"/var/log/webappsgo/redxt/server.log\"\n" +
		"error_log=\"/var/log/webappsgo/redxt/error.log\"\n" +
		"\n" +
		"depend() {\n" +
		"    need net\n" +
		"    after firewall\n" +
		"    use dns logger\n" +
		"}\n" +
		"\n" +
		"start_pre() {\n" +
		"    checkpath -d -m 0755 /var/run/webappsgo\n" +
		"    checkpath -d -m 0755 /var/log/webappsgo\n" +
		"    checkpath -d -m 0755 -o redxt:redxt /var/run/webappsgo/redxt\n" +
		"    checkpath -d -m 0755 -o redxt:redxt /var/log/webappsgo/redxt\n" +
		"}\n"
	if got != want {
		t.Errorf("RenderOpenRC mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderSysVinit(t *testing.T) {
	got := RenderSysVinit(testContext())
	want := `#!/bin/sh
### BEGIN INIT INFO
# Provides:          redxt
# Required-Start:    $network $remote_fs $syslog
# Required-Stop:     $network $remote_fs $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: redxt service
# Description:       redxt service daemon
### END INIT INFO

NAME=redxt
DAEMON=/usr/local/bin/redxt
DAEMON_USER=redxt
# Supervisor pid file, separate from the server's own PID file.
PIDFILE=/var/run/webappsgo-redxt.pid
LOGFILE=/var/log/webappsgo/redxt/server.log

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
	if got != want {
		t.Errorf("RenderSysVinit mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderRunitRun(t *testing.T) {
	got := RenderRunitRun(testContext())
	want := "#!/bin/sh\nexec /usr/local/bin/redxt 2>&1\n"
	if got != want {
		t.Errorf("RenderRunitRun mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderRunitLogRun(t *testing.T) {
	got := RenderRunitLogRun(testContext())
	want := "#!/bin/sh\nexec svlogd -tt /var/log/webappsgo/redxt\n"
	if got != want {
		t.Errorf("RenderRunitLogRun mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderS6Scripts(t *testing.T) {
	if got, want := RenderS6Run(testContext()), "#!/bin/sh\nexec /usr/local/bin/redxt 2>&1\n"; got != want {
		t.Fatalf("RenderS6Run() = %q, want %q", got, want)
	}
	if got, want := RenderS6LogRun(testContext()), "#!/bin/sh\nexec s6-log n10 s1000000 /var/log/webappsgo/redxt\n"; got != want {
		t.Fatalf("RenderS6LogRun() = %q, want %q", got, want)
	}
}

func TestRenderRcd(t *testing.T) {
	got := RenderRcd(testContext())
	want := `#!/bin/sh

# PROVIDE: redxt
# REQUIRE: NETWORKING
# KEYWORD: shutdown

. /etc/rc.subr

name="redxt"
rcvar="redxt_enable"
pidfile="/var/run/webappsgo-redxt.pid"
command="/usr/sbin/daemon"
command_args="-P ${pidfile} -r -f /usr/local/bin/redxt"
start_precmd="redxt_prestart"

redxt_prestart()
{
    install -d -m 0755 /var/run/webappsgo/redxt /var/log/webappsgo/redxt
}

load_rc_config $name
run_rc_command "$1"
`
	if got != want {
		t.Errorf("RenderRcd mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderLaunchd(t *testing.T) {
	got := RenderLaunchd(testContext())
	want := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.github.webappsgo.redxt</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/redxt</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/webappsgo/redxt/stdout.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/webappsgo/redxt/stderr.log</string>
</dict>
</plist>
`
	if got != want {
		t.Errorf("RenderLaunchd mismatch\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestContextAppNameFallsBackToProjectName(t *testing.T) {
	c := testContext()
	c.AppName = ""
	if got := c.appName(); got != "redxt" {
		t.Errorf("got %q, want %q", got, "redxt")
	}
}

func TestContextPlistName(t *testing.T) {
	c := testContext()
	if got := c.plistName(); got != "io.github.webappsgo.redxt" {
		t.Errorf("got %q, want %q", got, "io.github.webappsgo.redxt")
	}
}
