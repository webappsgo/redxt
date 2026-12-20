package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestApplyClusterBootstrapReplacesConnectionsAndSecrets(t *testing.T) {
	p := testPaths(t)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg.Server.Database.Password = "local-db-password"
	cfg.Server.Cache.Password = "local-cache-password"
	if err := cfg.Save(); err != nil {
		t.Fatalf("save local config: %v", err)
	}
	sharedKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	err = cfg.ApplyClusterBootstrap(ClusterBootstrap{
		Database:      Database{Type: "postgres", Host: "db.cluster.test", Port: 5432, Name: "redxt", User: "redxt", Password: "shared-db-password"},
		Cache:         Cache{Type: "valkey", Host: "cache.cluster.test", Port: 6379},
		EncryptionKey: sharedKey,
		Secrets: map[string]string{
			"server.security.encryption_key_version":     "3",
			"server.token":                               "adm_cluster_token",
			"server.metrics.auth.tokens.prometheus":      "mtr_prometheus",
			"server.contact.admin.webhooks.slack_secret": "shared-webhook-secret",
		},
	})
	if err != nil {
		t.Fatalf("ApplyClusterBootstrap: %v", err)
	}
	if cfg.Server.Database.Host != "db.cluster.test" || cfg.Server.Database.Password != "shared-db-password" || cfg.Server.Cache.Host != "cache.cluster.test" || cfg.Server.Cache.Password != "" || cfg.Server.Security.EncryptionKey != sharedKey || cfg.Server.Security.EncryptionKeyVersion != 3 || !cfg.Server.Cluster.Enabled {
		t.Fatalf("applied config has wrong connection or key values: database=%+v cache=%+v security=%+v", cfg.Server.Database, cfg.Server.Cache, cfg.Server.Security)
	}
	serverYAML, err := os.ReadFile(p.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), "shared-db-password") || strings.Contains(string(serverYAML), sharedKey) || strings.Contains(string(serverYAML), "adm_cluster_token") {
		t.Fatalf("server.yml contains a bootstrap secret:\n%s", serverYAML)
	}
	secretYAML, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"shared-db-password", sharedKey, "adm_cluster_token", "mtr_prometheus", "shared-webhook-secret"} {
		if !strings.Contains(string(secretYAML), value) {
			t.Errorf("secrets.yml is missing %q:\n%s", value, secretYAML)
		}
	}
	var secrets yaml.Node
	if err := yaml.Unmarshal(secretYAML, &secrets); err != nil {
		t.Fatalf("parse secrets.yml: %v", err)
	}
	root := secrets.Content[0]
	for _, path := range [][]string{
		{"db", "password"}, {"server", "security", "encryption_key"}, {"server", "security", "encryption_key_version"}, {"metrics", "prometheus", "token"},
	} {
		if _, ok := yamlPathValue(root, path); !ok {
			t.Errorf("secrets.yml is missing canonical key %s", strings.Join(path, "."))
		}
	}
	for _, path := range [][]string{
		{"server", "database", "password"}, {"server", "database", "token"}, {"server", "database", "url"},
		{"server", "cache", "password"}, {"server", "cache", "url"},
		{"server", "metrics", "auth", "tokens", "prometheus"},
	} {
		if _, ok := yamlPathValue(root, path); ok {
			t.Errorf("secrets.yml retained legacy key %s", strings.Join(path, "."))
		}
	}
	if strings.Contains(string(secretYAML), "local-cache-password") {
		t.Fatalf("secrets.yml retained the first-run cache credential:\n%s", secretYAML)
	}
}

func TestClusterAgentSigningKeyIsSharedAndEncryptedAtRest(t *testing.T) {
	p := testPaths(t)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	sharedKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := cfg.ApplyClusterBootstrap(ClusterBootstrap{
		Database:      Database{Type: "postgres", Host: "db.cluster.test"},
		Cache:         Cache{Type: "valkey", Host: "cache.cluster.test"},
		EncryptionKey: sharedKey,
		Secrets: map[string]string{
			"server.security.encryption_key_version": "1",
			"server.agents.signing_key":              "private-agent-signing-key",
		},
	}); err != nil {
		t.Fatalf("ApplyClusterBootstrap: %v", err)
	}
	if cfg.Server.Agents.SigningKey != "private-agent-signing-key" {
		t.Fatal("cluster bootstrap did not install the shared agent signing key")
	}
	secretsPath := filepath.Join(p.Config, "secrets.yml")
	content, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read secrets.yml: %v", err)
	}
	if strings.Contains(string(content), "private-agent-signing-key") || !strings.Contains(string(content), "signing_key: enc:v1:") {
		t.Fatalf("agent signing key is not encrypted in secrets.yml:\n%s", content)
	}
	loaded, err := Load(p)
	if err != nil {
		t.Fatalf("reload cluster configuration: %v", err)
	}
	if loaded.Server.Agents.SigningKey != "private-agent-signing-key" {
		t.Fatalf("encrypted shared agent signing key did not survive config reload: got %q, warnings=%v", loaded.Server.Agents.SigningKey, loaded.Warnings())
	}
}

func TestApplyClusterBootstrapRemovesLocalConnectionCredentials(t *testing.T) {
	p := testPaths(t)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg.Server.Database.Password = "local-db-password"
	cfg.Server.Database.Token = "local-db-token"
	cfg.Server.Cache.Password = "local-cache-password"
	cfg.Server.Cache.URL = "valkey://:local-cache-password@cache.local.test"
	if err := cfg.Save(); err != nil {
		t.Fatalf("save local credentials: %v", err)
	}
	if err := cfg.ApplyClusterBootstrap(ClusterBootstrap{
		Database:      Database{URL: "postgres://shared-user:shared-password@db.cluster.test/redxt"}, // trufflehog:ignore
		Cache:         Cache{URL: "valkey://cache.cluster.test"},
		EncryptionKey: base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}); err != nil {
		t.Fatalf("ApplyClusterBootstrap: %v", err)
	}
	secretYAML, err := os.ReadFile(filepath.Join(p.Config, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"local-db-password", "local-db-token", "local-cache-password"} {
		if strings.Contains(string(secretYAML), value) {
			t.Errorf("secrets.yml retained local credential %q:\n%s", value, secretYAML)
		}
	}
	if !strings.Contains(string(secretYAML), "postgres://shared-user:shared-password@db.cluster.test/redxt") { // trufflehog:ignore
		t.Fatalf("secrets.yml is missing the shared credentialed database URL:\n%s", secretYAML)
	}
	var secrets yaml.Node
	if err := yaml.Unmarshal(secretYAML, &secrets); err != nil {
		t.Fatalf("parse secrets.yml: %v", err)
	}
	root := secrets.Content[0]
	for _, path := range [][]string{{"db", "url"}, {"server", "security", "encryption_key"}} {
		if _, ok := yamlPathValue(root, path); !ok {
			t.Errorf("secrets.yml is missing canonical key %s", strings.Join(path, "."))
		}
	}
	for _, path := range [][]string{
		{"server", "database", "password"}, {"server", "database", "token"}, {"server", "database", "url"},
		{"server", "cache", "password"}, {"server", "cache", "url"},
	} {
		if _, ok := yamlPathValue(root, path); ok {
			t.Errorf("secrets.yml retained legacy key %s", strings.Join(path, "."))
		}
	}
}
