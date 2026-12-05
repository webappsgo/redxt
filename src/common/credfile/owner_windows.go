//go:build windows

package credfile

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func checkOwner(path string, file *os.File, _ os.FileInfo) error {
	descriptor, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read credential file owner %s: %w", path, err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return fmt.Errorf("read credential file owner %s: %w", path, err)
	}
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("read current user for credential file %s: %w", path, err)
	}
	defer func() { _ = token.Close() }()
	currentUser, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("read current user for credential file %s: %w", path, err)
	}
	if !windows.EqualSid(owner, currentUser.User.Sid) {
		return fmt.Errorf("credential file %s must be owned by the current user", path)
	}
	return nil
}
