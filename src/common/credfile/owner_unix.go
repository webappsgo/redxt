//go:build !windows

package credfile

import (
	"fmt"
	"os"
	"syscall"
)

func checkOwner(path string, _ *os.File, info os.FileInfo) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("credential file %s must be owned by the current user", path)
	}
	return nil
}
