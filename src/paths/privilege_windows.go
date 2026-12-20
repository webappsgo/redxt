//go:build windows

package paths

import (
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

var startedSystemMode = systemModeAtStart()

// IsPrivileged reports whether the current process has an elevated Windows
// access token, including an Administrator token launched through UAC.
func IsPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func systemModeAtStart() bool {
	if IsPrivileged() {
		return true
	}
	isService, err := svc.IsWindowsService()
	return err == nil && isService
}

func StartedSystemMode() bool {
	return startedSystemMode
}
