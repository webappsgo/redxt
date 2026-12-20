package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClusterSecretValuesSharesAllPersistedSecretsExceptEncryptionKey(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Database.Password = "database-password"
	cfg.Server.Security.EncryptionKey = "local-encryption-key"
	cfg.Server.Security.EncryptionKeyVersion = 1
	values, err := cfg.ClusterSecretValues()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(values["server.database.password"]); got != "database-password" {
		t.Fatalf("database password encoding = %q", got)
	}
	if _, ok := values["server.security.encryption_key"]; ok {
		t.Fatal("cluster snapshot included the local encryption key")
	}
	if got := strings.TrimSpace(values["server.security.encryption_key_version"]); got != "1" {
		t.Fatalf("encryption key version encoding = %q, want 1", got)
	}
}

func TestSavePublishesClusterSecretsBeforeWritingLocalFiles(t *testing.T) {
	p := testPaths(t)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Database.Password = "database-password"
	cfg.SetClusterSecretWriter(func(values map[string]string) error {
		if strings.TrimSpace(values["server.database.password"]) != "database-password" {
			t.Fatalf("cluster writer received database password encoding %q", values["server.database.password"])
		}
		return os.ErrPermission
	})
	if err := cfg.Save(); err == nil {
		t.Fatal("Save succeeded despite failed cluster publication")
	}
	if _, err := os.Stat(cfg.SecretsFile()); !os.IsNotExist(err) {
		t.Fatalf("secrets file was written before cluster publication: %v", err)
	}
}

func TestApplyClusterSecretValuesPreservesCommentsAndRemovesStaleKeys(t *testing.T) {
	p := testPaths(t)
	path := filepath.Join(p.Config, "secrets.yml")
	if err := os.WriteFile(path, []byte("# operator comment\nserver:\n  token: old-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyClusterSecretValues(map[string]string{"server.token": "new-token\n"}, []string{"server.token", "server.database.password"}); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "# operator comment") || !strings.Contains(string(content), "new-token") || strings.Contains(string(content), "old-token") {
		t.Fatalf("cluster secret rewrite lost comments or stale values: %s", content)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets file mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestApplyClusterSecretValuesEncryptsProtectedSecretsAtRest(t *testing.T) {
	p := testPaths(t)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	cfg.Server.Security.EncryptionKeyVersion = 1
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.ApplyClusterSecretValues(map[string]string{"server.agents.signing_key": "cluster-agent-key\n"}, nil); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(cfg.SecretsFile())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(content), "cluster-agent-key") || !strings.Contains(string(content), "enc:v1:") {
		t.Fatalf("agent signing key was not encrypted at rest: %s", content)
	}
	loaded, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Agents.SigningKey != "cluster-agent-key" {
		t.Fatalf("reloaded signing key = %q", loaded.Server.Agents.SigningKey)
	}
}
