package config

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// DefaultClusterNodeID returns the node identity required for a hostname,
// generating a stable-format fallback when the hostname cannot supply one.
func DefaultClusterNodeID(hostname string) (string, error) {
	label := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if separator := strings.IndexByte(label, '.'); separator >= 0 {
		label = label[:separator]
	}
	if validClusterNodeID(label) {
		return label, nil
	}
	value := make([]byte, 4)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return "node-" + hex.EncodeToString(value), nil
}

func validClusterNodeID(value string) bool {
	if len(value) == 0 || len(value) > 63 || !clusterNodeIDAlphaNumeric(value[0]) || !clusterNodeIDAlphaNumeric(value[len(value)-1]) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !clusterNodeIDAlphaNumeric(value[i]) && value[i] != '-' {
			return false
		}
	}
	return true
}

func clusterNodeIDAlphaNumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}
