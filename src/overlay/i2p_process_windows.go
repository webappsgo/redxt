//go:build windows

package overlay

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func i2pdProcessCommandLine(pid int) ([]byte, error) {
	if pid < 1 {
		return nil, fmt.Errorf("invalid process id")
	}
	filter := "ProcessId = " + strconv.Itoa(pid)
	command := "$p=Get-CimInstance Win32_Process -Filter '" + filter + "'; if ($null -ne $p) { [Console]::Write($p.CommandLine) }"
	output, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command).Output()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(output)) == "" {
		return nil, os.ErrNotExist
	}
	return output, nil
}

func terminateStaleI2PD(pid int) error {
	command := "Stop-Process -Id " + strconv.Itoa(pid) + " -Force -ErrorAction Stop"
	return exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command).Run()
}
