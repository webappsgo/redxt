package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRemoveBackupPasswordSecret(t *testing.T) {
	configDir := t.TempDir()
	cfg := DefaultConfig()
	cfg.SetPath(filepath.Join(configDir, "server.yml"))
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg.Server.Security.EncryptionKeyVersion = 1
	cfg.Server.Backup.Encryption.Password = "scheduled-backup-secret"
	if err := cfg.Save(); err != nil {
		t.Fatalf("save encrypted backup password: %v", err)
	}
	secretPath := filepath.Join(configDir, "secrets.yml")
	stored, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("read secrets file: %v", err)
	}
	if strings.Contains(string(stored), "scheduled-backup-secret") {
		t.Fatal("secrets file contains the plaintext backup password")
	}
	cfg.Server.Backup.Encryption.Password = ""
	if err := cfg.Save(); err != nil {
		t.Fatalf("save empty backup password: %v", err)
	}
	if err := cfg.RemoveBackupPasswordSecret(); err != nil {
		t.Fatalf("remove backup password secret: %v", err)
	}
	stored, err = os.ReadFile(secretPath)
	if err != nil {
		t.Fatalf("read updated secrets file: %v", err)
	}
	if strings.Contains(string(stored), "encryption_password") || strings.Contains(string(stored), "scheduled-backup-secret") {
		t.Fatalf("secrets file retains removed backup password: %s", stored)
	}
}

func TestSetRestoredBackupPasswordEncryptsSecret(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	serverYAML := []byte("server:\n  security:\n    encryption_key_version: 1\n")
	secretsYAML := []byte("server:\n  token: operator-token\n  security:\n    encryption_key: " + key + "\n")
	encoded, err := SetRestoredBackupPassword(serverYAML, secretsYAML, "new-scheduled-secret")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "new-scheduled-secret") {
		t.Fatal("restored secrets contain the scheduled-backup password in plaintext")
	}
	if !strings.Contains(string(encoded), "encryption_password: enc:v1:") || !strings.Contains(string(encoded), "token: operator-token") {
		t.Fatalf("restored secrets are missing the encrypted password or preserved token: %s", encoded)
	}
}
