package security

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEncryptClusterBootstrapSupportsAutomatedJoinWithoutTokenID(t *testing.T) {
	key := strings.Repeat("k", 64)
	input := ClusterBootstrapInput{
		ClusterID: "cluster_abc123", ClusterName: "redxt", EncryptionKey: "encryption-key",
		Database: ClusterBootstrapDatabase{Driver: "postgres"},
		Cache:    ClusterBootstrapCache{Type: "valkey"},
	}
	payload, err := EncryptClusterBootstrap(key, "node2.example.test", input)
	if err != nil {
		t.Fatalf("EncryptClusterBootstrap: %v", err)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal bootstrap: %v", err)
	}
	if strings.Contains(string(encoded), "token_id") {
		t.Fatalf("automated bootstrap exposed a token ID: %s", encoded)
	}
	cipher, err := NewClusterJoinCipher(key, input.ClusterID, "node2.example.test")
	if err != nil {
		t.Fatalf("NewClusterJoinCipher: %v", err)
	}
	defer cipher.Close()
	plain, err := cipher.Decrypt("encryption.key_encrypted", payload.Encryption.KeyEncrypted)
	if err != nil || string(plain) != input.EncryptionKey {
		t.Fatalf("decrypt encryption key = %q, %v", plain, err)
	}
}
