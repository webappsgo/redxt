package startup

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

func newProcessClusterInstanceID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("startup: generate process cluster instance ID: %w", err)
	}
	return hex.EncodeToString(value[:]), nil
}
