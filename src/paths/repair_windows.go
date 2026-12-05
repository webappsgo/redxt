//go:build windows

package paths

import "fmt"

func repairAllPermissions(_ Paths, _ PermissionRepairOptions) error {
	return fmt.Errorf("paths: Windows permission repair requires the PART 8 private ACL implementation")
}
