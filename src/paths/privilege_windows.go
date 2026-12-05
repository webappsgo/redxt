//go:build windows

package paths

import "golang.org/x/sys/windows"

// IsPrivileged reports whether the current process has an elevated Windows
// access token, including an Administrator token launched through UAC.
func IsPrivileged() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
