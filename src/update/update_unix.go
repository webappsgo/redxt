//go:build !windows

package update

import (
	"fmt"
	"os"
	"syscall"
)

func stopWindowsServiceAndWait(serviceName string) error {
	_ = serviceName
	return fmt.Errorf("update: Windows service manager is unavailable on this platform")
}

// replaceBinary replaces the running binary at currentPath with
// newBinaryPath (Unix). Unix allows renaming over a running executable —
// the old inode stays mapped in memory until the process exits, and the
// new file takes over on the next start.
func replaceBinary(currentPath, newBinaryPath string) error {
	info, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("update: stat current binary: %w", err)
	}
	previousPath := PreviousBinaryPath(currentPath)
	if _, err := os.Lstat(previousPath); err == nil {
		return fmt.Errorf("update: previous binary still exists; finalize or recover the pending update first")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("update: inspect previous binary: %w", err)
	}

	if err := os.Rename(currentPath, previousPath); err != nil {
		return fmt.Errorf("update: preserve current binary: %w", err)
	}
	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		if restoreErr := os.Rename(previousPath, currentPath); restoreErr != nil {
			return fmt.Errorf("update: replace binary: %v; restore original binary: %w", err, restoreErr)
		}
		return fmt.Errorf("update: replace binary: %w", err)
	}
	mode := info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	if err := os.Chmod(currentPath, mode); err != nil {
		return fmt.Errorf("update: restore permissions: %w", err)
	}

	return nil
}

func rollbackBinary(currentPath, previousPath string) error {
	if err := os.Rename(previousPath, currentPath); err != nil {
		return fmt.Errorf("update: restore previous binary: %w", err)
	}
	return nil
}

// restartSelf re-executes the current process in place (Unix).
func restartSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(exe, os.Args, os.Environ())
}
