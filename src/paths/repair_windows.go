//go:build windows

package paths

import (
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func repairAllPermissions(p Paths, options PermissionRepairOptions) error {
	if !StartedSystemMode() {
		return nil
	}
	serviceSID, err := windowsServiceSID(internalName)
	if err != nil {
		return fmt.Errorf("paths: resolving Windows service SID: %w", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("paths: resolving Local System SID: %w", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("paths: resolving Administrators SID: %w", err)
	}
	privateDirs := []string{
		filepath.Join(p.Config, "server.d"), filepath.Join(p.Config, "ssl"),
		filepath.Join(p.Config, "tor"), filepath.Join(p.Config, "i2p"),
		filepath.Join(p.Data, "assets"), filepath.Join(p.Data, "security"),
		filepath.Join(p.Data, "tor"), filepath.Join(p.Data, "tor", "site"),
		filepath.Join(p.Data, "i2p"), filepath.Join(p.Data, "i2p", "site"),
		p.SSL, p.Security,
	}
	privateFiles := []string{p.ConfigFile, filepath.Join(p.Config, "secrets.yml")}
	seen := make(map[string]struct{})
	for _, root := range append(privateDirs, privateFiles...) {
		if root == "" {
			continue
		}
		resolved, err := resolveDeclaredWindowsPath(root)
		if err != nil {
			return fmt.Errorf("paths: resolving %s: %w", root, err)
		}
		resolved = filepath.Clean(resolved)
		if _, ok := seen[strings.ToLower(resolved)]; ok {
			continue
		}
		seen[strings.ToLower(resolved)] = struct{}{}
		info, err := os.Lstat(resolved)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("paths: inspecting %s: %w", root, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("paths: resolved private path %s remains a symbolic link", root)
		}
		if err := repairPrivateWindowsACL(resolved, info.IsDir(), serviceSID, systemSID, adminsSID, options); err != nil {
			return fmt.Errorf("paths: repairing %s: %w", root, err)
		}
		if !info.IsDir() {
			continue
		}
		err = filepath.WalkDir(resolved, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if path == resolved || entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if err := repairPrivateWindowsACL(path, entry.IsDir(), serviceSID, systemSID, adminsSID, options); err != nil {
				return fmt.Errorf("repairing %s: %w", path, err)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("paths: walking private tree %s: %w", root, err)
		}
	}
	return nil
}

func enforcePrivateFileACL(path string) error {
	if !StartedSystemMode() {
		return nil
	}
	serviceSID, err := windowsServiceSID(internalName)
	if err != nil {
		return fmt.Errorf("paths: resolving Windows service SID: %w", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("paths: resolving Local System SID: %w", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("paths: resolving Administrators SID: %w", err)
	}
	return repairPrivateWindowsACL(path, false, serviceSID, systemSID, adminsSID, PermissionRepairOptions{})
}

func windowsServiceSID(serviceName string) (*windows.SID, error) {
	if serviceName == "" {
		return nil, errors.New("empty service name")
	}
	name := utf16.Encode([]rune(strings.ToUpper(serviceName)))
	encodedName := make([]byte, len(name)*2)
	for index, unit := range name {
		binary.LittleEndian.PutUint16(encodedName[index*2:], unit)
	}
	digest := sha1.Sum(encodedName)
	return windows.StringToSid(fmt.Sprintf("S-1-5-80-%d-%d-%d-%d-%d",
		binary.LittleEndian.Uint32(digest[0:4]),
		binary.LittleEndian.Uint32(digest[4:8]),
		binary.LittleEndian.Uint32(digest[8:12]),
		binary.LittleEndian.Uint32(digest[12:16]),
		binary.LittleEndian.Uint32(digest[16:20]),
	))
}

// WindowsServiceSID returns the virtual service account SID used by the
// installed system service.
func WindowsServiceSID(serviceName string) (*windows.SID, error) {
	return windowsServiceSID(serviceName)
}

func repairPrivateWindowsACL(path string, directory bool, serviceSID, systemSID, adminsSID *windows.SID, options PermissionRepairOptions) error {
	sddl, err := privateWindowsACL(serviceSID, systemSID, adminsSID, directory)
	if err != nil {
		return err
	}
	desired, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("building private ACL: %w", err)
	}
	existing, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading existing security descriptor: %w", err)
	}
	owner, _, err := existing.Owner()
	if err != nil {
		return fmt.Errorf("reading owner: %w", err)
	}
	ownerChanged := false
	if !trustedWindowsOwner(owner, serviceSID, systemSID, adminsSID) {
		if !windows.GetCurrentProcessToken().IsElevated() {
			return fmt.Errorf("untrusted owner %s; elevated repair is required", owner.String())
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, adminsSID, nil, nil, nil); err != nil {
			return fmt.Errorf("setting trusted owner: %w", err)
		}
		ownerChanged = true
	}
	if !ownerChanged && descriptorDACL(existing.String()) == descriptorDACL(desired.String()) {
		return nil
	}
	dacl, _, err := desired.DACL()
	if err != nil {
		return fmt.Errorf("reading private ACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return err
	}
	if options.OnACLRepair != nil {
		options.OnACLRepair(path)
	}
	return nil
}

func trustedWindowsOwner(owner, serviceSID, systemSID, adminsSID *windows.SID) bool {
	return owner != nil && (owner.Equals(serviceSID) || owner.Equals(systemSID) || owner.Equals(adminsSID))
}

func descriptorDACL(sddl string) string {
	index := strings.Index(sddl, "D:")
	if index < 0 {
		return ""
	}
	return sddl[index:]
}

func privateWindowsACL(serviceSID, systemSID, adminsSID *windows.SID, directory bool) (string, error) {
	if serviceSID == nil || systemSID == nil || adminsSID == nil {
		return "", errors.New("paths: private ACL requires service, System, and Administrators SIDs")
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	return fmt.Sprintf("D:P(A;%s;GA;;;%s)(A;%s;GA;;;%s)(A;%s;GA;;;%s)",
		flags, serviceSID.String(), flags, systemSID.String(), flags, adminsSID.String()), nil
}

func resolveDeclaredWindowsPath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return resolveWindowsPathLinks(filepath.Clean(absolute), 0)
}

func resolveWindowsPathLinks(path string, depth int) (string, error) {
	if depth > 64 {
		return "", errors.New("too many symbolic link components")
	}
	volume := filepath.VolumeName(path)
	rest := strings.TrimPrefix(path, volume)
	separator := string(filepath.Separator)
	current := volume + separator
	parts := strings.Split(strings.TrimLeft(rest, separator), separator)
	for index, part := range parts {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return filepath.Join(append([]string{current}, parts[index+1:]...)...), nil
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
		target = filepath.Join(append([]string{filepath.Clean(target)}, parts[index+1:]...)...)
		return resolveWindowsPathLinks(target, depth+1)
	}
	return current, nil
}
