package security

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// GenerateOneShotToken returns 32 bytes of cryptographic randomness encoded
// with URL-safe base64 without padding, as required for one-time credentials.
func GenerateOneShotToken() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("security: generate one-shot token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}
