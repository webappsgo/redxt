//go:build linux

package overlay

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestI2PProcessUsesParentDeathSignal(t *testing.T) {
	cmd := exec.Command("true")
	setI2PParentDeathSignal(cmd)
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Pdeathsig != syscall.SIGTERM {
		t.Fatalf("parent death signal = %v, want SIGTERM", cmd.SysProcAttr)
	}
}

func TestI2PParentDeathKillsChild(t *testing.T) {
	pidPath := filepath.Join(t.TempDir(), "child.pid")
	parent := exec.Command(os.Args[0], "-test.run=^TestI2PParentDeathHelper$")
	parent.Env = append(os.Environ(), "I2P_PARENT_HELPER_PIDFILE="+pidPath)
	if err := parent.Start(); err != nil {
		t.Fatalf("start parent helper: %v", err)
	}
	defer func() {
		_ = parent.Process.Kill()
		_ = parent.Wait()
	}()

	deadline := time.Now().Add(5 * time.Second)
	var childPID int
	for time.Now().Before(deadline) {
		contents, err := os.ReadFile(pidPath)
		if err == nil {
			childPID, err = strconv.Atoi(string(contents))
			if err == nil {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if childPID < 1 {
		t.Fatal("helper did not report the child process id")
	}
	if err := parent.Process.Kill(); err != nil {
		t.Fatalf("kill parent helper: %v", err)
	}
	_ = parent.Wait()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		err := syscall.Kill(childPID, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if stat, statErr := os.ReadFile("/proc/" + strconv.Itoa(childPID) + "/stat"); statErr == nil {
			fields := strings.Fields(string(stat))
			if len(fields) > 2 && fields[2] == "Z" {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("child process %d survived parent termination", childPID)
}

func TestI2PParentDeathHelper(t *testing.T) {
	pidPath := os.Getenv("I2P_PARENT_HELPER_PIDFILE")
	if pidPath == "" {
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestI2PParentDeathGrandchild$")
	child.Env = append(os.Environ(), "I2P_PARENT_DEATH_GRANDCHILD=1")
	setI2PParentDeathSignal(child)
	if err := child.Start(); err != nil {
		t.Fatalf("start grandchild: %v", err)
	}
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
		t.Fatalf("write child pid: %v", err)
	}
	select {}
}

func TestI2PParentDeathGrandchild(t *testing.T) {
	if os.Getenv("I2P_PARENT_DEATH_GRANDCHILD") != "1" {
		return
	}
	select {}
}
