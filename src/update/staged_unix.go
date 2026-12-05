//go:build !windows

package update

import (
	"fmt"
	"os"
	"syscall"
)

func openOwnedStagedFile(path string, serviceUID int) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || int(stat.Uid) != serviceUID {
		_ = file.Close()
		return nil, fmt.Errorf("staged entry is not a regular file owned by the service account")
	}
	return file, nil
}
