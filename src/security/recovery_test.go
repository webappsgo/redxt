package security

import (
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
)

func TestGenerateRecoveryKeys(t *testing.T) {
	keys, hashes, err := GenerateRecoveryKeys()
	if err != nil {
		t.Fatalf("GenerateRecoveryKeys: %v", err)
	}
	if len(keys) != RecoveryKeyCount || len(hashes) != RecoveryKeyCount {
		t.Fatalf("GenerateRecoveryKeys returned %d keys and %d hashes", len(keys), len(hashes))
	}
	format := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}$`)
	seen := make(map[string]struct{}, len(keys))
	for i, key := range keys {
		if !format.MatchString(key) {
			t.Errorf("key %q does not match the specified recovery-key format", key)
		}
		if _, exists := seen[key]; exists {
			t.Errorf("duplicate recovery key %q", key)
		}
		seen[key] = struct{}{}
		decoded, err := hex.DecodeString(hashes[i])
		if err != nil || len(decoded) != 32 {
			t.Errorf("hash for %q is not a SHA-256 digest: %q", key, hashes[i])
		}
		if !VerifyRecoveryKey(key, hashes[i]) {
			t.Errorf("generated key %q did not verify against its hash", key)
		}
		if !VerifyRecoveryKey("  "+strings.ToUpper(key)+"  ", hashes[i]) {
			t.Errorf("uppercased key %q did not verify", key)
		}
	}
}

func TestHashRecoveryKeyRejectsInvalidFormat(t *testing.T) {
	for _, key := range []string{"", "a1b2c3d4e5f6", "a1b2c3d4-e5f", "a1b2c3d4-e5fg", "a1b2c3d4-E5F6-extra"} {
		if hash, ok := HashRecoveryKey(key); ok || hash != "" {
			t.Errorf("HashRecoveryKey(%q) = (%q, %t), want empty and invalid", key, hash, ok)
		}
		if VerifyRecoveryKey(key, "anything") {
			t.Errorf("VerifyRecoveryKey accepted malformed key %q", key)
		}
	}
}
