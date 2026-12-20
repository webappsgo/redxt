//go:build windows

package paths

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestRepairPrivateWindowsACLReplacesInheritedPermissions(t *testing.T) {
	serviceSID, err := windows.StringToSid("S-1-5-80-1-2-3-4-5")
	if err != nil {
		t.Fatalf("StringToSid(service): %v", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(system): %v", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(administrators): %v", err)
	}

	directory := t.TempDir()
	descriptor, err := windows.GetNamedSecurityInfo(directory, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(owner): %v", err)
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		t.Fatalf("Owner: %v", err)
	}
	if !trustedWindowsOwner(owner, serviceSID, systemSID, adminsSID) {
		t.Skip("temporary directory owner is not a trusted service owner")
	}
	file := filepath.Join(directory, "secret.yml")
	if err := os.WriteFile(file, []byte("secret"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	for _, target := range []struct {
		path      string
		directory bool
	}{{directory, true}, {file, false}} {
		if err := repairPrivateWindowsACL(target.path, target.directory, serviceSID, systemSID, adminsSID, PermissionRepairOptions{}); err != nil {
			t.Fatalf("repairPrivateWindowsACL(%q): %v", target.path, err)
		}
		descriptor, err := windows.GetNamedSecurityInfo(target.path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%q): %v", target.path, err)
		}
		sddl, err := privateWindowsACL(serviceSID, systemSID, adminsSID, target.directory)
		if err != nil {
			t.Fatalf("privateWindowsACL(%q): %v", target.path, err)
		}
		want, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatalf("SecurityDescriptorFromString(%q): %v", target.path, err)
		}
		if descriptor.String() != want.String() {
			t.Errorf("DACL for %q = %q, want %q", target.path, descriptor.String(), want.String())
		}
	}
}

func TestTrustedWindowsOwnerRejectsUntrustedSID(t *testing.T) {
	serviceSID, _ := windows.StringToSid("S-1-5-80-1-2-3-4-5")
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(system): %v", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(administrators): %v", err)
	}
	untrustedSID, err := windows.StringToSid("S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatalf("StringToSid(untrusted): %v", err)
	}
	if trustedWindowsOwner(untrustedSID, serviceSID, systemSID, adminsSID) {
		t.Fatal("trustedWindowsOwner accepted an untrusted owner")
	}
}

func TestWindowsServiceSIDMatchesServiceNameMapping(t *testing.T) {
	for _, name := range []string{"ALG", "alg"} {
		sid, err := windowsServiceSID(name)
		if err != nil {
			t.Fatalf("windowsServiceSID(%q): %v", name, err)
		}
		if got, want := sid.String(), "S-1-5-80-2387347252-3645287876-2469496166-3824418187-3586569773"; got != want {
			t.Errorf("windowsServiceSID(%q) = %s, want %s", name, got, want)
		}
	}
	if _, err := windowsServiceSID(""); err == nil {
		t.Fatal("windowsServiceSID accepted an empty service name")
	}
}
