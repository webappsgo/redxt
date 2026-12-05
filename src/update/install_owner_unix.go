//go:build !windows

package update

import (
	"os"
	"path/filepath"
	"syscall"
)

func preserveInstallMetadata(candidatePath string, currentInfo os.FileInfo) error {
	stat, ok := currentInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return os.ErrPermission
	}
	if err := os.Chown(candidatePath, int(stat.Uid), int(stat.Gid)); err != nil {
		return err
	}
	mode := currentInfo.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	return os.Chmod(candidatePath, mode)
}

func preserveInstallOwner(candidatePath, currentPath string) error {
	_ = candidatePath
	_ = currentPath
	return nil
}

func privateUpdateStateFile(path string, info os.FileInfo) bool {
	_ = path
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}

func userOwnsInstall(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	fileStat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(fileStat.Uid) != os.Geteuid() {
		return false
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return false
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	return ok && int(dirStat.Uid) == os.Geteuid() && dirInfo.Mode().Perm()&0o200 != 0
}
