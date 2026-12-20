package config

import (
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestStageAndActivateEncryptionKey(t *testing.T) {
	p := testPaths(t)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Security.EncryptionKey = oldKey
	cfg.Server.Security.EncryptionKeyVersion = 1
	cfg.Server.Agents.SigningKey = "agent-signing-test-key"
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = map[string]string{"CF_API_TOKEN": "dns-provider-test-key"}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}

	newKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.StageEncryptionKey(newKey, 2); err != nil {
		t.Fatal(err)
	}
	stagedKey, stagedVersion, exists, err := cfg.StagedEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	if !exists || stagedKey != newKey || stagedVersion != 2 {
		t.Fatalf("staged key matches new key: %t, version = %d, exists = %t", stagedKey == newKey, stagedVersion, exists)
	}
	active, err := os.ReadFile(cfg.SecretsFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(active), oldKey) || strings.Contains(string(active), newKey) {
		t.Fatal("staging changed the active encryption key")
	}
	staged, err := os.ReadFile(cfg.SecretsFile() + ".new")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(staged), "enc:v2:") || strings.Contains(string(staged), "agent-signing-test-key") || strings.Contains(string(staged), "dns-provider-test-key") {
		t.Fatal("staged secrets did not re-encrypt the existing credentials")
	}
	stagedInfo, err := os.Stat(cfg.SecretsFile() + ".new")
	if err != nil {
		t.Fatal(err)
	}
	if stagedInfo.Mode().Perm() != 0o600 {
		t.Fatalf("staged file mode = %04o, want 0600", stagedInfo.Mode().Perm())
	}
	if err := cfg.StageEncryptionKey(newKey, 2); err == nil {
		t.Fatal("staging overwrote an unfinished rotation")
	}

	if err := cfg.ActivateStagedEncryptionKey(); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Security.EncryptionKey != newKey || cfg.Server.Security.EncryptionKeyVersion != 2 {
		t.Fatal("configuration did not adopt the activated encryption key")
	}
	if _, err := os.Stat(cfg.SecretsFile() + ".new"); !os.IsNotExist(err) {
		t.Fatalf("staged file remains after activation: %v", err)
	}
	loaded, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Security.EncryptionKey != newKey || loaded.Server.Security.EncryptionKeyVersion != 2 {
		t.Fatal("activated encryption key did not persist")
	}
	if loaded.Server.Agents.SigningKey != "agent-signing-test-key" || loaded.Server.SSL.LetsEncrypt.DNSCredentials["CF_API_TOKEN"] != "dns-provider-test-key" {
		t.Fatal("activated encryption key did not unlock re-encrypted secrets")
	}
}

func TestDiscardStagedEncryptionKeyRequiresMatchingGeneration(t *testing.T) {
	p := testPaths(t)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Security.EncryptionKey = oldKey
	cfg.Server.Security.EncryptionKeyVersion = 1
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	newKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.StageEncryptionKey(newKey, 2); err != nil {
		t.Fatal(err)
	}
	if err := cfg.DiscardStagedEncryptionKey(oldKey, 2); err == nil {
		t.Fatal("discard accepted a different key")
	}
	if _, _, exists, err := cfg.StagedEncryptionKey(); err != nil || !exists {
		t.Fatalf("mismatched discard removed staged key: exists = %t, error = %v", exists, err)
	}
	if err := cfg.DiscardStagedEncryptionKey(newKey, 2); err != nil {
		t.Fatalf("discard matching staged key: %v", err)
	}
	if _, _, exists, err := cfg.StagedEncryptionKey(); err != nil || exists {
		t.Fatalf("matching discard left staged key: exists = %t, error = %v", exists, err)
	}
	if cfg.Server.Security.EncryptionKey != oldKey || cfg.Server.Security.EncryptionKeyVersion != 1 {
		t.Fatal("discard changed the active encryption key")
	}
}
