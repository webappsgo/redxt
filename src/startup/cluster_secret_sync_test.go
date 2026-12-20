package startup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
	"gopkg.in/yaml.v3"
)

func TestApplyClusterSecretSnapshotReloadsAgentSigningKey(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := paths.Paths{Config: configDir, ConfigFile: filepath.Join(configDir, "server.yml"), Data: filepath.Join(root, "data")}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	encryptionKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("GenerateEncryptionKey: %v", err)
	}
	oldSigningKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatalf("GenerateAgentSigningKey old: %v", err)
	}
	newSigningKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatalf("GenerateAgentSigningKey new: %v", err)
	}
	cfg.Server.Security.EncryptionKey = encryptionKey
	cfg.Server.Security.EncryptionKeyVersion = 1
	cfg.Server.Agents.SigningKey = oldSigningKey
	if err := cfg.Save(); err != nil {
		t.Fatalf("save initial configuration: %v", err)
	}
	cipher, err := clusterSecretCipher(cfg)
	if err != nil {
		t.Fatalf("clusterSecretCipher: %v", err)
	}
	encoded, err := yaml.Marshal(newSigningKey)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}
	sealed, err := cipher.EncryptString(string(encoded))
	if err != nil {
		t.Fatalf("EncryptString: %v", err)
	}
	node := &Server{Config: cfg, Paths: p, clusterNodeID: "secondary"}
	node.clusterSecretVersion = 1
	node.clusterSecretKeys = []string{"server.agents.signing_key"}
	if err := node.applyClusterSecretSnapshot(database.ClusterSecretsSnapshot{
		Version: 2,
		Entries: []database.ClusterSecretEntry{{
			Key: "server.agents.signing_key", ValueEnc: "enc:" + sealed, Version: 2, UpdatedBy: "primary",
		}},
		Revisions: map[string]int64{"server.agents.signing_key": 2},
	}); err != nil {
		t.Fatalf("applyClusterSecretSnapshot: %v", err)
	}
	if node.Config.Server.Agents.SigningKey != newSigningKey {
		t.Fatal("cluster reload did not activate the rotated agent signing key")
	}
	contents, err := os.ReadFile(cfg.SecretsFile())
	if err != nil {
		t.Fatalf("read secrets file: %v", err)
	}
	if strings.Contains(string(contents), newSigningKey) || !strings.Contains(string(contents), "enc:v1:") {
		t.Fatal("cluster reload did not keep the agent signing key encrypted at rest")
	}
	if node.clusterSecretVersion != 2 || node.clusterSecretRevisions["server.agents.signing_key"] != 2 {
		t.Fatalf("reloaded cluster secret state = version %d revisions %#v", node.clusterSecretVersion, node.clusterSecretRevisions)
	}
}

func TestClusterSecretRevisionRejectsOnlyNewerSameKeyChanges(t *testing.T) {
	current := map[string]int64{
		"server.token":             4,
		"server.database.password": 6,
		"server.backup.password":   7,
		"server.new.password":      0,
	}
	observed := map[string]int64{
		"server.token":             3,
		"server.database.password": 6,
		"server.backup.password":   5,
	}
	if !clusterSecretChangedAfterObservation("server.token", current, observed) {
		t.Fatal("newer token update was not detected")
	}
	if clusterSecretChangedAfterObservation("server.database.password", current, observed) {
		t.Fatal("unchanged database password revision was treated as a conflict")
	}
	if clusterSecretChangedAfterObservation("server.new.password", current, observed) {
		t.Fatal("unobserved new secret was treated as a conflict")
	}
	if !clusterSecretChangedAfterObservation("server.backup.password", current, observed) {
		t.Fatal("new tombstone revision was not detected")
	}
}
