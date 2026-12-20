//go:build windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func windowsAdminMember() bool {
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		return false
	}
	for _, group := range groups.AllGroups() {
		if windows.EqualSid(group.Sid, adminSID) {
			return true
		}
	}
	return false
}

func windowsInteractiveSession() bool {
	if isService, err := svc.IsWindowsService(); err == nil && isService {
		return false
	}
	for _, handle := range []windows.Handle{windows.Handle(os.Stdin.Fd()), windows.Handle(os.Stdout.Fd())} {
		var mode uint32
		if windows.GetConsoleMode(handle, &mode) == nil {
			return true
		}
	}
	return false
}

func RunPlatformEscalation(method Method, binaryPath string, args []string) error {
	if method != MethodUAC && method != MethodRunas {
		return fmt.Errorf("service: unsupported Windows escalation method %q", method)
	}
	commandLine := make([]string, 0, len(args)+1)
	commandLine = append(commandLine, windows.EscapeArg(binaryPath))
	for _, arg := range args {
		commandLine = append(commandLine, windows.EscapeArg(arg))
	}
	joined := strings.Join(commandLine, " ")
	if method == MethodUAC {
		verb, err := windows.UTF16PtrFromString("runas")
		if err != nil {
			return err
		}
		file, err := windows.UTF16PtrFromString(binaryPath)
		if err != nil {
			return err
		}
		parameters, err := windows.UTF16PtrFromString(strings.TrimPrefix(joined, windows.EscapeArg(binaryPath)+" "))
		if err != nil {
			return err
		}
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		workingDirectory, err := windows.UTF16PtrFromString(cwd)
		if err != nil {
			return err
		}
		return windows.ShellExecute(0, verb, file, parameters, workingDirectory, windows.SW_NORMAL)
	}
	runas, err := exec.LookPath("runas.exe")
	if err != nil {
		return fmt.Errorf("service: runas.exe is unavailable: %w", err)
	}
	cmd := exec.Command(runas, "/user:Administrator", joined)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}
