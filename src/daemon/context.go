package daemon

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var serviceManagerDetector = detectServiceManager

// DetectServiceManager identifies whether a service manager or an
// application container owns the process lifecycle.
func DetectServiceManager() string {
	return serviceManagerDetector()
}

func detectServiceManager() string {
	if os.Getenv("INVOCATION_ID") != "" {
		return "systemd"
	}
	if os.Getenv("RC_SVCNAME") != "" {
		return "openrc"
	}
	if pid1, err := os.ReadFile("/proc/1/comm"); err == nil {
		switch strings.TrimSpace(string(pid1)) {
		case "systemd":
			return "systemd"
		case "openrc-init":
			return "openrc"
		case "init":
			if _, err := os.Stat("/run/openrc"); err == nil {
				return "openrc"
			}
		}
	}
	if os.Getenv("SVDIR") != "" {
		return "runit"
	}
	if os.Getenv("S6_LOGGING") != "" {
		return "s6"
	}
	if isApplicationContainer() {
		return "container"
	}
	if os.Getppid() == 1 {
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			return "systemd"
		}
		if _, err := os.Stat("/run/openrc"); err == nil {
			return "openrc"
		}
		if runtime.GOOS == "darwin" {
			return "launchd"
		}
		if _, err := os.Stat("/etc/init.d"); err == nil {
			if _, systemdErr := os.Stat("/run/systemd/system"); os.IsNotExist(systemdErr) {
				return "sysv"
			}
		}
	}
	if _, err := os.Stat("/etc/rc.subr"); err == nil {
		return "rcd"
	}
	return "manual"
}

func isApplicationContainer() bool {
	for _, path := range []string{"/.dockerenv", "/run/.containerenv", "/dev/lxc"} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	if os.Getenv("container") != "" || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	parent := parentProcessName()
	switch parent {
	case "tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit":
		return true
	}
	if isSelfWrapper(parent, filepath.Base(os.Args[0]), IsChild()) {
		return true
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		content := string(data)
		for _, marker := range []string{"docker", "kubepods", "lxc"} {
			if strings.Contains(content, marker) {
				return true
			}
		}
	}
	return false
}

func isSelfWrapper(parent, executable string, daemonChild bool) bool {
	return !daemonChild && executable != "" && parent == executable
}

func parentProcessName() string {
	ppid := os.Getppid()
	if data, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(ppid), "comm")); err == nil {
		return strings.TrimSpace(string(data))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "ps", "-p", strconv.Itoa(ppid), "-o", "comm=").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}
