package security

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

func TestClusterJoinCipherRoundTripAndContextBinding(t *testing.T) {
	cipher, err := NewClusterJoinCipher("node_abcdefghijklmnopqrstuvwxyz123456", "cluster_abc123", "node2.example.com")
	if err != nil {
		t.Fatalf("NewClusterJoinCipher: %v", err)
	}
	defer cipher.Close()
	plain := []byte(`{"username":"redxt","password":"secret"}`)
	first, err := cipher.Encrypt("database.password_encrypted", plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	second, err := cipher.Encrypt("database.password_encrypted", plain)
	if err != nil {
		t.Fatalf("Encrypt second field: %v", err)
	}
	if first == second {
		t.Fatal("Encrypt reused the same nonce for identical plaintext")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(first)
	if err != nil || len(decoded) < 1+12+16 || decoded[0] != clusterJoinWireVersion {
		t.Fatalf("wire payload = %x, err %v", decoded, err)
	}
	got, err := cipher.Decrypt("database.password_encrypted", first)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Decrypt() = %q, %v", got, err)
	}
	if _, err := cipher.Decrypt("cache.password_encrypted", first); !errors.Is(err, ErrInvalidClusterJoinCiphertext) {
		t.Fatalf("Decrypt accepted ciphertext moved to another field: %v", err)
	}

	other, err := NewClusterJoinCipher("node_abcdefghijklmnopqrstuvwxyz123456", "other_cluster", "other.example.com")
	if err != nil {
		t.Fatalf("NewClusterJoinCipher(other): %v", err)
	}
	defer other.Close()
	if _, err := other.Decrypt("database.password_encrypted", first); !errors.Is(err, ErrInvalidClusterJoinCiphertext) {
		t.Fatalf("Decrypt accepted ciphertext for another cluster and hostname: %v", err)
	}
}

func TestClusterJoinCipherRejectsMalformedWireData(t *testing.T) {
	cipher, err := NewClusterJoinCipher("cluster-admin-key-with-at-least-64-printable-characters-0123456789abcdef", "cluster_abc123", "node2.example.com")
	if err != nil {
		t.Fatalf("NewClusterJoinCipher: %v", err)
	}
	defer cipher.Close()
	if _, err := cipher.Decrypt("encryption.key_encrypted", "%%%not-base64%%%"); !errors.Is(err, ErrInvalidClusterJoinCiphertext) {
		t.Fatalf("Decrypt malformed base64 error = %v", err)
	}
	short := base64.StdEncoding.EncodeToString([]byte{clusterJoinWireVersion, 1, 2})
	if _, err := cipher.Decrypt("encryption.key_encrypted", short); !errors.Is(err, ErrInvalidClusterJoinCiphertext) {
		t.Fatalf("Decrypt short payload error = %v", err)
	}
	unsupported := base64.StdEncoding.EncodeToString([]byte{2, 0, 0, 0})
	if _, err := cipher.Decrypt("encryption.key_encrypted", unsupported); !errors.Is(err, ErrInvalidClusterJoinCiphertext) {
		t.Fatalf("Decrypt unsupported version error = %v", err)
	}
}

func TestNewClusterJoinCipherRejectsInvalidContext(t *testing.T) {
	for _, tc := range []struct {
		name, token, clusterID, hostname string
	}{
		{name: "empty credential", clusterID: "cluster", hostname: "node.example.com"},
		{name: "empty cluster", token: "token", hostname: "node.example.com"},
		{name: "ambiguous cluster", token: "token", clusterID: "cluster|other", hostname: "node.example.com"},
		{name: "whitespace credential", token: "bad token", clusterID: "cluster", hostname: "node.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewClusterJoinCipher(tc.token, tc.clusterID, tc.hostname); err == nil {
				t.Fatal("NewClusterJoinCipher accepted invalid input")
			}
		})
	}
}
