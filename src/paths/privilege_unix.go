//go:build !windows

package paths

import "os"

// IsPrivileged reports whether the process began under the root account.
func IsPrivileged() bool {
	return os.Geteuid() == 0
}

func StartedSystemMode() bool {
	return startedElevated
}
