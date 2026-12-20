//go:build linux

package startup

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/webappsgo/redxt/src/config"
)

func TestUnprivilegedProcessReceivesPermissionErrorForPrivilegedPort(t *testing.T) {
	const helperEnv = "REDXT_TEST_UNPRIVILEGED_BIND"
	if os.Getenv(helperEnv) == "1" {
		if os.Getenv("GOCOVERDIR") != "" {
			t.Fatal("coverage directory must not be inherited by the unprivileged helper")
		}
		if os.Geteuid() != 65534 {
			t.Fatalf("helper effective UID = %d, want 65534", os.Geteuid())
		}
		port, err := strconv.Atoi(os.Getenv("REDXT_TEST_PRIVILEGED_PORT"))
		if err != nil {
			t.Fatalf("parse privileged test port: %v", err)
		}
		cfg := config.DefaultConfig()
		cfg.Server.Listen = "127.0.0.1"
		cfg.Server.Port = port
		cfg.Server.SSL.Enabled = false
		cfg.Server.SSL.Port = 0
		cfg.DNS.Enabled = false
		cfg.TFTP.Enabled = false
		cfg.DHCPv4.Enabled = false
		cfg.DHCPv6.Enabled = false
		listeners, bindErr := bindPrivilegedListeners(cfg)
		if bindErr == nil {
			_ = listeners.close()
			t.Log("LOW_PRIVILEGED_PORT_BIND_ALLOWED")
			return
		}
		var portErr *privilegedPortBindError
		if !errors.As(bindErr, &portErr) || !isPermissionBindError(portErr.Err) {
			t.Fatalf("unprivileged privileged-port bind error = %v, want EACCES or EPERM", bindErr)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("the kernel permission check requires a root test parent to drop credentials")
	}
	port := availablePrivilegedTCPPort(t)
	binary, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatalf("open test executable: %v", err)
	}
	unprivilegedTempDir, err := os.MkdirTemp("", "redxt-privileged-port-")
	if err != nil {
		t.Fatalf("create unprivileged helper temp directory: %v", err)
	}
	if err := os.Chown(unprivilegedTempDir, 65534, 65534); err != nil {
		_ = os.RemoveAll(unprivilegedTempDir)
		t.Fatalf("set unprivileged helper temp directory owner: %v", err)
	}
	unprivilegedTemp, err := os.Open(unprivilegedTempDir)
	if err != nil {
		_ = os.RemoveAll(unprivilegedTempDir)
		t.Fatalf("open unprivileged helper temp directory: %v", err)
	}
	t.Cleanup(func() {
		if err := binary.Close(); err != nil {
			t.Errorf("close test executable: %v", err)
		}
		if err := unprivilegedTemp.Close(); err != nil {
			t.Errorf("close unprivileged helper temp directory: %v", err)
		}
		if err := os.RemoveAll(unprivilegedTempDir); err != nil {
			t.Errorf("remove unprivileged helper temp directory: %v", err)
		}
	})
	command := exec.Command("/proc/self/fd/3", "-test.run=^TestUnprivilegedProcessReceivesPermissionErrorForPrivilegedPort$")
	environment := make([]string, 0, len(os.Environ())+3)
	for _, value := range os.Environ() {
		if strings.HasPrefix(value, "GOCOVERDIR=") || strings.HasPrefix(value, "TMPDIR=") {
			continue
		}
		environment = append(environment, value)
	}
	command.Env = append(environment, helperEnv+"=1", "REDXT_TEST_PRIVILEGED_PORT="+strconv.Itoa(port), "TMPDIR=/proc/self/fd/4")
	command.ExtraFiles = []*os.File{binary, unprivilegedTemp}
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("unprivileged subprocess failed: %v\n%s", err, output)
	}
	if strings.Contains(string(output), "LOW_PRIVILEGED_PORT_BIND_ALLOWED") {
		t.Skip("kernel permits unprivileged binding to the selected low port")
	}
}
