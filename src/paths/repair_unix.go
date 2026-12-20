//go:build !windows

package paths

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func repairAllPermissions(p Paths, options PermissionRepairOptions) error {
	generalMode, fileMode := DirMode(), PIDFileMode()
	privateDirs := []string{
		filepath.Join(p.Config, "server.d"), filepath.Join(p.Config, "ssl"),
		filepath.Join(p.Config, "tor"), filepath.Join(p.Config, "i2p"),
		filepath.Join(p.Data, "assets"), filepath.Join(p.Data, "security"),
		filepath.Join(p.Data, "tor"), filepath.Join(p.Data, "tor", "site"),
		filepath.Join(p.Data, "i2p"), filepath.Join(p.Data, "i2p", "site"),
		p.SSL, p.Security,
	}
	privateFiles := []string{p.ConfigFile, filepath.Join(p.Config, "secrets.yml")}
	privateRoots := make([]string, 0, len(privateDirs)+len(privateFiles))
	for _, path := range append(privateDirs, privateFiles...) {
		if path == "" {
			continue
		}
		resolved, err := resolveDeclaredPath(path)
		if err != nil {
			return fmt.Errorf("paths: resolving %s: %w", path, err)
		}
		privateRoots = append(privateRoots, filepath.Clean(resolved))
	}

	backup := ""
	if p.Backup != "" {
		var err error
		backup, err = resolveDeclaredPath(p.Backup)
		if err != nil {
			return fmt.Errorf("paths: resolving backup %s: %w", p.Backup, err)
		}
		backup = filepath.Clean(backup)
	}
	roots := []string{p.Config, p.Data, p.Cache, p.Logs, p.DB, p.SSL, p.Security,
		p.ConfigFile, p.LogFile, p.PIDFile, p.Backup}
	roots = append(roots, privateDirs...)
	roots = append(roots, privateFiles...)
	directoryRoots := append([]string{p.Config, p.Data, p.Cache, p.Logs, p.DB, p.Backup, p.SSL, p.Security}, privateDirs...)
	directorySet := make(map[string]bool, len(directoryRoots))
	for _, root := range directoryRoots {
		if root == "" {
			continue
		}
		resolved, err := resolveDeclaredPath(root)
		if err != nil {
			return fmt.Errorf("paths: resolving directory %s: %w", root, err)
		}
		directorySet[filepath.Clean(resolved)] = true
	}
	seen := map[string]bool{}
	for _, root := range roots {
		if root == "" {
			continue
		}
		resolved, err := resolveDeclaredPath(root)
		if err != nil {
			return fmt.Errorf("paths: resolving %s: %w", root, err)
		}
		resolved = filepath.Clean(resolved)
		if seen[resolved] {
			continue
		}
		seen[resolved] = true
		info, err := os.Lstat(resolved)
		if os.IsNotExist(err) && directorySet[resolved] {
			mode := generalMode
			if isPrivate(resolved, privateRoots) {
				mode = DirModeSensitive
			}
			if err := os.MkdirAll(resolved, mode); err != nil {
				return fmt.Errorf("paths: creating %s: %w", root, err)
			}
			info, err = os.Lstat(resolved)
		}
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("paths: inspecting %s: %w", root, err)
		}
		if resolved == backup {
			if err := repairMode(resolved, info.IsDir(), isPrivate(resolved, privateRoots), generalMode, fileMode, options); err != nil {
				return fmt.Errorf("paths: repairing backup %s: %w", root, err)
			}
			continue
		}
		walk := info.IsDir()
		if info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if walk {
			err = filepath.WalkDir(resolved, func(path string, entry fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if path != resolved && backup != "" && within(backup, path) {
					if entry.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if entry.Type()&os.ModeSymlink != 0 {
					return nil
				}
				return repairMode(path, entry.IsDir(), isPrivate(path, privateRoots),
					generalMode, fileMode, options)
			})
		} else {
			err = repairMode(resolved, false, isPrivate(resolved, privateRoots), generalMode, fileMode, options)
		}
		if err != nil {
			return fmt.Errorf("paths: repairing %s: %w", root, err)
		}
	}
	return nil
}

func enforcePrivateFileACL(string) error {
	return nil
}

func repairMode(path string, directory, private bool, generalDir, generalFile os.FileMode, options PermissionRepairOptions) error {
	old, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if old.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	want := generalFile
	if directory {
		want = generalDir
	}
	if private {
		want = 0o600
		if directory {
			want = 0o700
		}
	}
	if !directory && isAuditLogPath(path, options.AuditFilename) {
		want = 0o600
		if options.AuditGroupEnabled {
			want = 0o640
		}
	}
	if options.AuditGroupEnabled && directory && options.AuditFilename != "" && filepath.Clean(path) == filepath.Clean(filepath.Dir(options.AuditFilename)) {
		want = os.ModeSetgid | 0o750
	}
	oldMode := old.Mode().Perm() | old.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)
	if oldMode == want {
		return nil
	}
	if err := os.Chmod(path, want); err != nil {
		if options.OnWarning != nil {
			options.OnWarning(path, oldMode, err)
		}
		if oldMode.Perm()&0o022 != 0 {
			return fmt.Errorf("%s remains group- or world-writable at mode %04o: %w", path, oldMode.Perm(), err)
		}
		return nil
	}
	if options.OnRepair != nil {
		options.OnRepair(path, oldMode, want)
	}
	return nil
}

func isAuditLogPath(path, configuredPath string) bool {
	if configuredPath == "" || filepath.Clean(filepath.Dir(path)) != filepath.Clean(filepath.Dir(configuredPath)) {
		return false
	}
	name := filepath.Base(path)
	configuredName := filepath.Base(configuredPath)
	if name == configuredName {
		return true
	}
	extension := filepath.Ext(configuredName)
	stem := strings.TrimSuffix(configuredName, extension)
	rotated := strings.TrimPrefix(name, stem+".")
	rotated = strings.TrimSuffix(rotated, ".gz")
	if extension != "" {
		if !strings.HasSuffix(rotated, extension) {
			return false
		}
		rotated = strings.TrimSuffix(rotated, extension)
	}
	if len(rotated) != len("20060102-150405") {
		return false
	}
	_, err := time.ParseInLocation("20060102-150405", rotated, time.UTC)
	return err == nil
}

func isPrivate(path string, roots []string) bool {
	for _, root := range roots {
		if within(root, path) {
			return true
		}
	}
	return false
}

func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolveDeclaredPath resolves symlink components in a declared app path,
// including the remaining suffix when the final target does not exist.
func resolveDeclaredPath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return resolvePathLinks(filepath.Clean(absolute), 0)
}

func resolvePathLinks(path string, depth int) (string, error) {
	if depth > 64 {
		return "", fmt.Errorf("too many symlink components")
	}
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(path), string(filepath.Separator)), string(filepath.Separator))
	current := string(filepath.Separator)
	for i, part := range parts {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return filepath.Join(append([]string{current}, parts[i+1:]...)...), nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		target, err := os.Readlink(current)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(current), target)
		}
		target = filepath.Join(append([]string{filepath.Clean(target)}, parts[i+1:]...)...)
		return resolvePathLinks(target, depth+1)
	}
	return current, nil
}
