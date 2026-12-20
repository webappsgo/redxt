//go:build windows

package update

import (
	"os"
	"path/filepath"
	"unsafe"

	"github.com/webappsgo/redxt/src/paths"
	"golang.org/x/sys/windows"
)

func setAttemptMarkerOwner(path string) error {
	if !paths.StartedSystemMode() {
		return nil
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	if !isWindowsServiceInstall(executable) {
		return nil
	}
	serviceSID, err := paths.WindowsServiceSID(paths.InternalName())
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, serviceSID, nil, nil, nil); err != nil {
		return err
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	if owner == nil || !owner.Equals(serviceSID) {
		return os.ErrPermission
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !privateUpdateStateFile(path, info) {
		return os.ErrPermission
	}
	return nil
}

func setRollbackNoticeOwner(path string, uid, gid int) error {
	_, _, _ = path, uid, gid
	return nil
}

func isWindowsServiceInstall(path string) bool {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil {
		return false
	}
	serviceSID, err := paths.WindowsServiceSID(paths.InternalName())
	if err != nil {
		return false
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return false
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	return windowsSystemInstallOwner(owner, serviceSID, systemSID, adminsSID)
}

func windowsSystemInstallOwner(owner, serviceSID, systemSID, adminsSID *windows.SID) bool {
	return owner != nil && (owner.Equals(serviceSID) || owner.Equals(systemSID) || owner.Equals(adminsSID))
}

func userOwnsInstall(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	for _, target := range []string{path, filepath.Dir(path)} {
		descriptor, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return false
		}
		owner, _, err := descriptor.Owner()
		if err != nil || !owner.Equals(user.User.Sid) {
			return false
		}
	}
	probe, err := os.CreateTemp(filepath.Dir(path), ".redxt-update-access-*")
	if err != nil {
		return false
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return false
	}
	return os.Remove(probePath) == nil
}

func privateUpdateStateFile(path string, info os.FileInfo) bool {
	if !info.Mode().IsRegular() {
		return false
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return false
	}
	broadSIDs := make([]*windows.SID, 0, 3)
	for _, sidType := range []windows.WELL_KNOWN_SID_TYPE{windows.WinWorldSid, windows.WinAuthenticatedUserSid, windows.WinBuiltinUsersSid} {
		sid, err := windows.CreateWellKnownSid(sidType)
		if err != nil {
			return false
		}
		broadSIDs = append(broadSIDs, sid)
	}
	writeMask := windows.ACCESS_MASK(windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || windows.ACCESS_MASK(ace.Mask)&writeMask == 0 {
			continue
		}
		aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		for _, broadSID := range broadSIDs {
			if aceSID.Equals(broadSID) {
				return false
			}
		}
	}
	return true
}

func ownedUpdateStateFile(path string) bool {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	return err == nil && owner != nil && owner.Equals(user.User.Sid)
}
