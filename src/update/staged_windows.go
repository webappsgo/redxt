//go:build windows

package update

import (
	"errors"
	"os"
)

func openOwnedStagedFile(string, int) (*os.File, error) {
	return nil, errors.New("update: staged system updates are not enabled on Windows")
}
