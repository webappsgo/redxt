package config

import (
	"errors"
	"path/filepath"
	"strings"
)

// ValidateDNSDnstapSocket accepts only a basename stored under the log root.
func ValidateDNSDnstapSocket(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "." || value == ".." || filepath.IsAbs(value) || filepath.Base(value) != value || strings.ContainsAny(value, `/\\`) || strings.IndexByte(value, 0) >= 0 {
		return "", errors.New("dns.dnstap.socket must be a safe basename under the log directory")
	}
	return value, nil
}
