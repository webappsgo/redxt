//go:build windows

package update

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// replaceBinary preserves the current executable as .previous until the
// candidate reaches readiness and an elevated startup finalizes the update.
func replaceBinary(currentPath, newBinaryPath string) error {
	oldPath := PreviousBinaryPath(currentPath)
	if _, err := os.Lstat(oldPath); err == nil {
		return fmt.Errorf("update: previous binary still exists; finalize or recover the pending update first")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("update: inspect previous binary: %w", err)
	}

	if err := os.Rename(currentPath, oldPath); err != nil {
		return fmt.Errorf("update: rename current binary: %w", err)
	}

	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		if restoreErr := os.Rename(oldPath, currentPath); restoreErr != nil {
			return fmt.Errorf("update: move new binary into place: %v; original binary restore failed: %w", err, restoreErr)
		}
		return fmt.Errorf("update: move new binary into place: %w", err)
	}

	return nil
}

func rollbackBinary(currentPath, previousPath string) error {
	failedPath := currentPath + ".failed"
	if _, err := os.Lstat(failedPath); err == nil {
		return fmt.Errorf("update: failed candidate path already exists; refusing rollback")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("update: inspect failed candidate path: %w", err)
	}
	if err := os.Rename(currentPath, failedPath); err != nil {
		return fmt.Errorf("update: move failed candidate aside: %w", err)
	}
	if err := os.Rename(previousPath, currentPath); err != nil {
		restoreErr := os.Rename(failedPath, currentPath)
		return fmt.Errorf("update: restore previous binary: %w", errors.Join(err, restoreErr))
	}
	if err := os.Remove(failedPath); err != nil {
		return fmt.Errorf("update: remove failed candidate: %w", err)
	}
	return nil
}

// restartSelf starts a new instance of the current process and exits
// (Windows). Windows has no exec()-style in-place process replacement,
// so a new process is spawned and this one exits once it has started.
func restartSelf() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("update: start new process: %w", err)
	}

	time.Sleep(100 * time.Millisecond)
	os.Exit(0)
	return nil
}
