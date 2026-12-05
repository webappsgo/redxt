package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

// RecoveryKeyCount is the number of one-time recovery keys issued at MFA setup.
const RecoveryKeyCount = 10

// GenerateRecoveryKeys returns ten unique plaintext keys and their SHA-256
// hashes. Callers display the plaintext values once and persist only hashes.
func GenerateRecoveryKeys() ([]string, []string, error) {
	keys := make([]string, 0, RecoveryKeyCount)
	hashes := make([]string, 0, RecoveryKeyCount)
	seen := make(map[string]struct{}, RecoveryKeyCount)
	for len(keys) < RecoveryKeyCount {
		var random [6]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, nil, err
		}
		encoded := hex.EncodeToString(random[:])
		key := encoded[:8] + "-" + encoded[8:]
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
		hashes = append(hashes, hashRecoveryKey(key))
	}
	return keys, hashes, nil
}

// HashRecoveryKey returns the SHA-256 hash of a correctly formatted key after
// trimming outer whitespace and normalizing hexadecimal letters to lowercase.
func HashRecoveryKey(key string) (string, bool) {
	canonical, ok := normalizeRecoveryKey(key)
	if !ok {
		return "", false
	}
	return hashRecoveryKey(canonical), true
}

// VerifyRecoveryKey compares a submitted key with its stored SHA-256 hash.
func VerifyRecoveryKey(key, expectedHash string) bool {
	hash, ok := HashRecoveryKey(key)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hash), []byte(expectedHash)) == 1
}

func normalizeRecoveryKey(key string) (string, bool) {
	key = strings.ToLower(strings.TrimSpace(key))
	if len(key) != 13 || key[8] != '-' {
		return "", false
	}
	for i, value := range key {
		if i == 8 {
			continue
		}
		if (value < '0' || value > '9') && (value < 'a' || value > 'f') {
			return "", false
		}
	}
	return key, true
}

func hashRecoveryKey(canonical string) string {
	digest := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(digest[:])
}
