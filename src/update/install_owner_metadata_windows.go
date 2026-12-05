//go:build windows

package update

import (
	"os"

	"golang.org/x/sys/windows"
)

func preserveInstallMetadata(candidatePath string, currentInfo os.FileInfo) error {
	return os.Chmod(candidatePath, currentInfo.Mode())
}

func preserveInstallOwner(candidatePath, currentPath string) error {
	descriptor, err := windows.GetNamedSecurityInfo(currentPath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(candidatePath, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
}
