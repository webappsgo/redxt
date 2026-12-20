package startup

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
	"gopkg.in/yaml.v3"
)

func TestPostgresSecondaryNodeReloadsRotatedAgentSigningKey(t *testing.T) {
	dsn := os.Getenv("REDXT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("REDXT_TEST_POSTGRES_URL is not set")
	}
	base, err := database.OpenServer(config.Database{Type: database.DriverPostgres, URL: dsn}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	schema := fmt.Sprintf("redxt_signing_reload_%d", time.Now().UnixNano())
	if _, err := base.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		_ = base.Close()
		t.Fatalf("create isolated PostgreSQL schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := base.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop isolated PostgreSQL schema: %v", err)
		}
		if err := base.Close(); err != nil {
			t.Errorf("close base PostgreSQL connection: %v", err)
		}
	})
	parsed, err := url.Parse(dsn)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") {
		t.Fatal("REDXT_TEST_POSTGRES_URL must be a PostgreSQL URL")
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	nodeDSN := parsed.String()
	primaryDB, err := database.OpenServer(config.Database{Type: database.DriverPostgres, URL: nodeDSN}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	secondaryDB, err := database.OpenServer(config.Database{Type: database.DriverPostgres, URL: nodeDSN}, t.TempDir())
	if err != nil {
		_ = primaryDB.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := secondaryDB.Close(); err != nil {
			t.Errorf("close secondary PostgreSQL connection: %v", err)
		}
		if err := primaryDB.Close(); err != nil {
			t.Errorf("close primary PostgreSQL connection: %v", err)
		}
	})
	if err := database.EnsureServerSchema(ctx, primaryDB); err != nil {
		t.Fatalf("ensure isolated PostgreSQL schema: %v", err)
	}
	encryptionKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	oldSigningKey, err := security.GenerateAgentSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	newNode := func(nodeID string) (*Server, *config.Config) {
		t.Helper()
		root := t.TempDir()
		configDir := filepath.Join(root, "config")
		dataDir := filepath.Join(root, "data")
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := paths.Paths{Config: configDir, ConfigFile: filepath.Join(configDir, "server.yml"), Data: dataDir}
		cfg, err := config.Load(p)
		if err != nil {
			t.Fatalf("load %s configuration: %v", nodeID, err)
		}
		cfg.Server.Security.EncryptionKey = encryptionKey
		cfg.Server.Security.EncryptionKeyVersion = 1
		cfg.Server.Agents.SigningKey = oldSigningKey
		cfg.Server.Database = config.Database{Type: database.DriverPostgres, URL: nodeDSN}
		if err := cfg.Save(); err != nil {
			t.Fatalf("save %s configuration: %v", nodeID, err)
		}
		return &Server{Config: cfg, Paths: p, clusterNodeID: nodeID}, cfg
	}
	primary, primaryConfig := newNode("primary")
	secondary, _ := newNode("secondary")
	primary.ServerDB = primaryDB
	secondary.ServerDB = secondaryDB
	cipher, err := clusterSecretCipher(primaryConfig)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := yaml.Marshal(oldSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := cipher.EncryptString(string(encoded))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.UpdateClusterSecrets(ctx, primaryDB,
		map[string]string{"server.agents.signing_key": "enc:" + sealed}, nil, "node:primary"); err != nil {
		t.Fatalf("seed shared signing key: %v", err)
	}
	if err := primary.syncClusterSecretSnapshot(ctx); err != nil {
		t.Fatalf("load initial signing key on primary: %v", err)
	}
	if err := secondary.syncClusterSecretSnapshot(ctx); err != nil {
		t.Fatalf("load initial signing key on secondary: %v", err)
	}
	if primary.Config.Server.Agents.SigningKey != oldSigningKey || secondary.Config.Server.Agents.SigningKey != oldSigningKey {
		t.Fatal("both nodes did not load the initial shared signing key")
	}
	loopContext, cancel := context.WithCancel(ctx)
	secondary.startClusterConfigSync(loopContext)
	t.Cleanup(func() {
		cancel()
		secondary.configSyncWG.Wait()
	})
	if err := primary.publishClusterSecretValues(map[string]string{"server.agents.signing_key": oldSigningKey}); err != nil {
		t.Fatalf("publish unchanged signing key: %v", err)
	}
	if err := primary.publishClusterSecretValues(map[string]string{"server.agents.signing_key": "unapproved-key"}); err == nil {
		t.Fatal("generic cluster secret publication accepted an operator signing-key change")
	}
	rotatedKID, previousKID, queued, err := primary.rotateAgentSigningKey(ctx, "integration-admin")
	if err != nil || rotatedKID == previousKID || queued != 0 {
		t.Fatalf("operator signing-key rotation = %s, %s, %d, %v", rotatedKID, previousKID, queued, err)
	}
	deadline := time.NewTimer(2 * clusterConfigPollInterval)
	defer deadline.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for secondary.Config.Server.Agents.SigningKey == oldSigningKey {
		select {
		case <-deadline.C:
			t.Fatal("secondary node did not reload the rotated signing key through its live cluster sync loop")
		case <-ticker.C:
		}
	}
	_, secondaryKID, err := security.AgentSigningPublicKey(secondary.Config.Server.Agents.SigningKey)
	if err != nil || secondaryKID != rotatedKID {
		t.Fatalf("secondary signing key ID = %s, %v; want %s", secondaryKID, err, rotatedKID)
	}
	contents, err := os.ReadFile(secondary.Config.SecretsFile())
	if err != nil {
		t.Fatalf("read secondary secrets file: %v", err)
	}
	if strings.Contains(string(contents), secondary.Config.Server.Agents.SigningKey) || !strings.Contains(string(contents), "enc:v1:") {
		t.Fatal("secondary node did not keep the reloaded signing key encrypted at rest")
	}
	if secondary.clusterSecretVersion <= primary.clusterSecretVersion-1 ||
		secondary.clusterSecretRevisions["server.agents.signing_key"] != primary.clusterSecretRevisions["server.agents.signing_key"] {
		t.Fatalf("secondary revision state = version %d revisions %#v; primary version %d revisions %#v",
			secondary.clusterSecretVersion, secondary.clusterSecretRevisions,
			primary.clusterSecretVersion, primary.clusterSecretRevisions)
	}
}
