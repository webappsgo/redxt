package security

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEncryptClusterBootstrapEncryptsSensitiveFieldsIndividually(t *testing.T) {
	input := ClusterBootstrapInput{
		ClusterID: "cluster_abc123", ClusterName: "redxt", TokenID: "token-id",
		Database:      ClusterBootstrapDatabase{Driver: "postgres", Host: "db.example.test", Port: 5432, Name: "redxt", Username: "redxt", Password: "database password", SSLMode: "require"},
		Cache:         ClusterBootstrapCache{Type: "valkey", Host: "cache.example.test", Port: 6379, Password: "cache password", TLS: true, TLSSkipVerify: false},
		EncryptionKey: "server encryption key", Secrets: map[string]string{"server.operator_token": "operator token"},
		TLSFiles: map[string]string{"db-ca.pem": "private CA bytes"},
	}
	token := "node_abcdefghijklmnopqrstuvwxyz123456"
	payload, err := EncryptClusterBootstrap(token, "node2.example.test", input)
	if err != nil {
		t.Fatalf("EncryptClusterBootstrap: %v", err)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("Marshal payload: %v", err)
	}
	for _, secret := range []string{"database password", "cache password", "server encryption key", "operator token", "private CA bytes"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("bootstrap payload contains plaintext secret %q", secret)
		}
	}
	if payload.Cluster.ID != input.ClusterID || payload.Cluster.Name != input.ClusterName || payload.TokenID != input.TokenID || payload.Database.Driver != "postgres" || payload.Cache.Type != "valkey" {
		t.Fatalf("public bootstrap fields are incomplete: %+v", payload)
	}
	cipher, err := NewClusterJoinCipher(token, input.ClusterID, "node2.example.test")
	if err != nil {
		t.Fatalf("NewClusterJoinCipher: %v", err)
	}
	defer cipher.Close()
	checks := []struct {
		field string
		value string
		want  string
	}{
		{"database.password_encrypted", payload.Database.PasswordEncrypted, input.Database.Password},
		{"cache.password_encrypted", payload.Cache.PasswordEncrypted, input.Cache.Password},
		{"encryption.key_encrypted", payload.Encryption.KeyEncrypted, input.EncryptionKey},
	}
	for _, check := range checks {
		plain, err := cipher.Decrypt(check.field, check.value)
		if err != nil || string(plain) != check.want {
			t.Fatalf("decrypt %s = %q, %v; want %q", check.field, plain, err, check.want)
		}
	}
	var secrets, tlsFiles map[string]string
	plain, err := cipher.Decrypt("secrets.encrypted", payload.Secrets.Encrypted)
	if err != nil || json.Unmarshal(plain, &secrets) != nil || secrets["server.operator_token"] != "operator token" {
		t.Fatalf("decrypt bootstrap secrets = %q, %v", plain, err)
	}
	plain, err = cipher.Decrypt("tls_files.encrypted", payload.TLSFiles.Encrypted)
	if err != nil || json.Unmarshal(plain, &tlsFiles) != nil || tlsFiles["db-ca.pem"] != "private CA bytes" {
		t.Fatalf("decrypt bootstrap TLS files = %q, %v", plain, err)
	}
}

func TestEncryptClusterBootstrapURLReplacesSeparateConnectionFields(t *testing.T) {
	input := ClusterBootstrapInput{
		ClusterID: "cluster_abc123", ClusterName: "redxt", TokenID: "token-id", EncryptionKey: "key",
		Database: ClusterBootstrapDatabase{Driver: "postgres", URL: "postgres://user:secret@db.example.test/redxt", Host: "ignored.example.test", Password: "ignored"}, // trufflehog:ignore
		Cache:    ClusterBootstrapCache{Type: "valkey", URL: "valkey://:secret@cache.example.test", Host: "ignored.example.test", Password: "ignored"},
	}
	payload, err := EncryptClusterBootstrap("token", "node2.example.test", input)
	if err != nil {
		t.Fatalf("EncryptClusterBootstrap: %v", err)
	}
	if payload.Database.URLEncrypted == "" || payload.Database.Driver != "" || payload.Database.Host != "" || payload.Database.PasswordEncrypted != "" {
		t.Fatalf("database URL payload also exposed separate fields: %+v", payload.Database)
	}
	if payload.Cache.URLEncrypted == "" || payload.Cache.Type != "" || payload.Cache.Host != "" || payload.Cache.PasswordEncrypted != "" {
		t.Fatalf("cache URL payload also exposed separate fields: %+v", payload.Cache)
	}
	cipher, err := NewClusterJoinCipher("token", input.ClusterID, "node2.example.test")
	if err != nil {
		t.Fatalf("NewClusterJoinCipher: %v", err)
	}
	defer cipher.Close()
	plain, err := cipher.Decrypt("database.url_encrypted", payload.Database.URLEncrypted)
	if err != nil || string(plain) != input.Database.URL {
		t.Fatalf("decrypt database URL = %q, %v", plain, err)
	}
	plain, err = cipher.Decrypt("cache.url_encrypted", payload.Cache.URLEncrypted)
	if err != nil || string(plain) != input.Cache.URL {
		t.Fatalf("decrypt cache URL = %q, %v", plain, err)
	}
}

func TestEncryptClusterBootstrapLeavesPasswordlessCacheCredentialEmpty(t *testing.T) {
	input := ClusterBootstrapInput{
		ClusterID: "cluster_abc123", ClusterName: "redxt", TokenID: "token-id", EncryptionKey: "key",
		Database: ClusterBootstrapDatabase{Driver: "postgres"},
		Cache:    ClusterBootstrapCache{Type: "valkey", Host: "cache.example.test", Port: 6379},
	}
	payload, err := EncryptClusterBootstrap("token", "node2.example.test", input)
	if err != nil {
		t.Fatalf("EncryptClusterBootstrap: %v", err)
	}
	if payload.Cache.PasswordEncrypted != "" {
		t.Fatalf("passwordless cache password_encrypted = %q; want empty", payload.Cache.PasswordEncrypted)
	}
}

func TestDecryptClusterBootstrapRoundTripsAndBindsHostname(t *testing.T) {
	input := ClusterBootstrapInput{
		ClusterID: "cluster_abc123", ClusterName: "redxt", TokenID: "token-id",
		Database:      ClusterBootstrapDatabase{Driver: "postgres", Host: "db.example.test", Port: 5432, Password: "db-password"},
		Cache:         ClusterBootstrapCache{Type: "valkey", Host: "cache.example.test", Port: 6379, Password: "cache-password", TLS: true},
		EncryptionKey: "encryption-key", Secrets: map[string]string{"server.operator_token": "operator-token"},
		TLSFiles: map[string]string{"db-ca.pem": "certificate bytes"},
	}
	token := "node_abcdefghijklmnopqrstuvwxyz123456"
	payload, err := EncryptClusterBootstrap(token, "node2.example.test", input)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptClusterBootstrap(token, "node2.example.test", payload)
	if err != nil {
		t.Fatalf("DecryptClusterBootstrap: %v", err)
	}
	if got.ClusterID != input.ClusterID || got.ClusterName != input.ClusterName || got.TokenID != input.TokenID || got.Database != input.Database || got.Cache != input.Cache || got.EncryptionKey != input.EncryptionKey || got.Secrets["server.operator_token"] != "operator-token" || got.TLSFiles["db-ca.pem"] != "certificate bytes" {
		t.Fatalf("decrypted bootstrap = %#v; want %#v", got, input)
	}
	if _, err := DecryptClusterBootstrap(token, "other.example.test", payload); err == nil {
		t.Fatal("DecryptClusterBootstrap accepted ciphertext for another hostname")
	}
	payload.Secrets.Encrypted = payload.TLSFiles.Encrypted
	if _, err := DecryptClusterBootstrap(token, "node2.example.test", payload); err == nil {
		t.Fatal("DecryptClusterBootstrap accepted ciphertext moved to another field")
	}
}

func TestDecryptClusterBootstrapURLConnections(t *testing.T) {
	input := ClusterBootstrapInput{
		ClusterID: "cluster_abc123", ClusterName: "redxt", EncryptionKey: "encryption-key",
		Database: ClusterBootstrapDatabase{Driver: "postgres", URL: "postgres://user:password@db.example.test/redxt"}, // trufflehog:ignore
		Cache:    ClusterBootstrapCache{Type: "valkey", URL: "valkey://:password@cache.example.test"},
	}
	payload, err := EncryptClusterBootstrap("token", "node2.example.test", input)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptClusterBootstrap("token", "node2.example.test", payload)
	if err != nil || got.Database.URL != input.Database.URL || got.Cache.URL != input.Cache.URL {
		t.Fatalf("decrypted connection URLs = %#v, %v", got, err)
	}
}
