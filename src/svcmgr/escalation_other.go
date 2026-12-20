//go:build !windows

package service

import "fmt"

func windowsAdminMember() bool        { return false }
func windowsInteractiveSession() bool { return false }

func RunPlatformEscalation(method Method, _ string, _ []string) error {
	return fmt.Errorf("service: Windows escalation method %q is unavailable on this platform", method)
}
