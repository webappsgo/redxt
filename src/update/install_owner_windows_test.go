//go:build windows

package update

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsSystemInstallOwnerClassification(t *testing.T) {
	serviceSID, err := windows.StringToSid("S-1-5-80-1-2-3-4-5")
	if err != nil {
		t.Fatalf("StringToSid(service): %v", err)
	}
	systemSID, err := windows.StringToSid("S-1-5-18")
	if err != nil {
		t.Fatalf("StringToSid(system): %v", err)
	}
	adminsSID, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		t.Fatalf("StringToSid(administrators): %v", err)
	}
	userSID, err := windows.StringToSid("S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatalf("StringToSid(user): %v", err)
	}

	for name, owner := range map[string]*windows.SID{
		"service":        serviceSID,
		"system":         systemSID,
		"administrators": adminsSID,
	} {
		if !windowsSystemInstallOwner(owner, serviceSID, systemSID, adminsSID) {
			t.Errorf("windowsSystemInstallOwner(%s) = false, want true", name)
		}
	}
	if windowsSystemInstallOwner(userSID, serviceSID, systemSID, adminsSID) {
		t.Error("windowsSystemInstallOwner accepted a per-user install owner")
	}
	if windowsSystemInstallOwner(nil, serviceSID, systemSID, adminsSID) {
		t.Error("windowsSystemInstallOwner accepted a missing owner")
	}
}
