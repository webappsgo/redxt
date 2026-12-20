package startup

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
)

func TestClusterPGPEnvelopeEncryptsBothKeysAtRest(t *testing.T) {
	cfg := config.DefaultConfig()
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("GenerateEncryptionKey: %v", err)
	}
	cfg.Server.Security.EncryptionKey = key
	cfg.Server.Security.EncryptionKeyVersion = 1
	installationSecret := security.Secret{Name: security.SecretInstallation, Value: bytes.Repeat([]byte{0x2a}, security.SecretLength), Version: 1}
	pair, err := security.GeneratePGPKeyPair("redxt", "security@example.test", installationSecret, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("GeneratePGPKeyPair: %v", err)
	}
	values, err := encryptClusterPGP(cfg, pair.Public, pair.PrivateEncrypted)
	if err != nil {
		t.Fatalf("encryptClusterPGP: %v", err)
	}
	if len(values) != 2 || !strings.HasPrefix(values[clusterPGPPublicKey], "enc:v1:") || !strings.HasPrefix(values[clusterPGPPrivateKey], "enc:v1:") {
		t.Fatalf("encrypted cluster values = %#v", values)
	}
	if strings.Contains(values[clusterPGPPublicKey], pair.Public) || strings.Contains(values[clusterPGPPrivateKey], pair.PrivateEncrypted) {
		t.Fatal("cluster values contain plaintext PGP material")
	}
	secretPair := database.PGPSecretPair{Public: values[clusterPGPPublicKey], PrivateEncrypted: values[clusterPGPPrivateKey], Found: true}
	public, privateEncrypted, found, err := decryptClusterPGP(cfg, secretPair)
	if err != nil || !found || public != pair.Public || privateEncrypted != pair.PrivateEncrypted {
		t.Fatalf("decryptClusterPGP() = found %t, public match %t, private match %t, err %v", found, public == pair.Public, privateEncrypted == pair.PrivateEncrypted, err)
	}
	privateArmored, err := security.DecryptPGPPrivateKey(privateEncrypted, installationSecret)
	if err != nil {
		t.Fatalf("decrypted cluster payload did not retain installation-secret encryption: %v", err)
	}
	publicFingerprint, err := security.PGPFingerprint(public)
	if err != nil {
		t.Fatalf("PGPFingerprint(public): %v", err)
	}
	privateFingerprint, err := security.PGPFingerprint(privateArmored)
	if err != nil || privateFingerprint != publicFingerprint {
		t.Fatalf("public/private fingerprints = %s/%s, err %v", publicFingerprint, privateFingerprint, err)
	}
}

func TestDecryptClusterPGPRejectsIncompleteAndUnreadablePair(t *testing.T) {
	cfg := config.DefaultConfig()
	key, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("GenerateEncryptionKey: %v", err)
	}
	cfg.Server.Security.EncryptionKey = key
	cfg.Server.Security.EncryptionKeyVersion = 1
	if _, _, found, err := decryptClusterPGP(cfg, database.PGPSecretPair{Public: "enc:v1:bad", Found: true}); err == nil || found {
		t.Fatalf("incomplete pair = found %t, err %v", found, err)
	}
	if _, _, found, err := decryptClusterPGP(cfg, database.PGPSecretPair{Public: "enc:v1:bad", PrivateEncrypted: "enc:v1:bad", Found: true}); err == nil || found {
		t.Fatalf("unreadable pair = found %t, err %v", found, err)
	}
}

func TestApplyClusterPGPBootstrapInstallsValidatedPair(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	installationSecretValue, installationSecretVersion, err := database.EnsureSecret(ctx, db, security.SecretInstallation, security.GenerateSecret)
	if err != nil {
		t.Fatalf("EnsureSecret: %v", err)
	}
	installationSecret, err := security.DecodeSecret(security.SecretInstallation, installationSecretValue, installationSecretVersion)
	if err != nil {
		t.Fatalf("DecodeSecret: %v", err)
	}
	pair, err := security.GeneratePGPKeyPair("redxt", "security@example.test", installationSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("GeneratePGPKeyPair: %v", err)
	}
	configDir := t.TempDir()
	if err := applyClusterPGPBootstrap(ctx, db, configDir, pair.Public, pair.PrivateEncrypted); err != nil {
		t.Fatalf("applyClusterPGPBootstrap: %v", err)
	}
	_, publicPath, privatePath := security.PGPKeyPaths(configDir)
	public, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatalf("read installed public key: %v", err)
	}
	private, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatalf("read installed encrypted private key: %v", err)
	}
	if string(public) != pair.Public || string(private) != pair.PrivateEncrypted {
		t.Fatal("installed cluster PGP files differ from the bootstrap keypair")
	}
	privateInfo, err := os.Stat(privatePath)
	if err != nil {
		t.Fatalf("stat installed private key: %v", err)
	}
	if privateInfo.Mode().Perm() != 0o600 {
		t.Fatalf("private key permissions = %o, want 600", privateInfo.Mode().Perm())
	}
	if err := applyClusterPGPBootstrap(ctx, db, t.TempDir(), pair.Public, "invalid"); err == nil {
		t.Fatal("applyClusterPGPBootstrap accepted a private key that did not match")
	}
}

func TestPostgresClusterPGPBootstrapAndNodeSync(t *testing.T) {
	dsn := os.Getenv("REDXT_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("REDXT_TEST_POSTGRES_URL is not set")
	}
	ctx := context.Background()
	db, err := database.OpenServer(config.Database{Type: database.DriverPostgres, URL: dsn}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	if existing, err := database.ReadPGPSecretPair(ctx, db); err != nil {
		t.Fatal(err)
	} else if existing.Found {
		t.Skip("live PostgreSQL database already contains a PGP keypair history")
	}
	installationSecretValue, installationSecretVersion, err := database.EnsureSecret(ctx, db, security.SecretInstallation, security.GenerateSecret)
	if err != nil {
		t.Fatalf("EnsureSecret: %v", err)
	}
	installationSecret, err := security.DecodeSecret(security.SecretInstallation, installationSecretValue, installationSecretVersion)
	if err != nil {
		t.Fatalf("DecodeSecret: %v", err)
	}
	encryptionKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatalf("GenerateEncryptionKey: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Server.ApplicationName = "redxt"
	cfg.Server.Database = config.Database{Type: database.DriverPostgres, URL: dsn}
	cfg.Server.Cache = config.Cache{Type: "none"}
	cfg.Server.Security.EncryptionKey = encryptionKey
	cfg.Server.Security.EncryptionKeyVersion = 1
	firstPair, err := security.GeneratePGPKeyPair("redxt", "security@example.test", installationSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("Generate first PGP keypair: %v", err)
	}
	firstEncrypted, err := encryptClusterPGP(cfg, firstPair.Public, firstPair.PrivateEncrypted)
	if err != nil {
		t.Fatal(err)
	}
	initialized, _, err := database.InitializePGPSecretPair(ctx, db, firstEncrypted[clusterPGPPublicKey], firstEncrypted[clusterPGPPrivateKey])
	if err != nil || !initialized {
		t.Fatalf("InitializePGPSecretPair: initialized=%t err=%v", initialized, err)
	}
	if _, err := database.EnsureClusterIdentity(ctx, db, cfg.Server.ApplicationName); err != nil {
		t.Fatalf("EnsureClusterIdentity: %v", err)
	}
	primary := &Server{ServerDB: db, Config: cfg}
	payload, err := primary.buildClusterBootstrap(ctx, strings.Repeat("k", 64), "joining.example.test", "join-token")
	if err != nil {
		t.Fatalf("buildClusterBootstrap: %v", err)
	}
	joined, err := security.DecryptClusterBootstrap(strings.Repeat("k", 64), "joining.example.test", payload)
	if err != nil {
		t.Fatalf("DecryptClusterBootstrap: %v", err)
	}
	if joined.Secrets[database.PGPPublicSecretName] != firstPair.Public || joined.Secrets[database.PGPPrivateSecretName] != firstPair.PrivateEncrypted {
		t.Fatal("cluster bootstrap did not deliver the shared PGP keypair")
	}
	firstNode := &Server{ServerDB: db, Config: cfg, Paths: paths.Paths{Config: t.TempDir()}}
	secondNode := &Server{ServerDB: db, Config: cfg, Paths: paths.Paths{Config: t.TempDir()}}
	for _, node := range []*Server{firstNode, secondNode} {
		if err := node.initializeClusterPGP(ctx); err != nil {
			t.Fatalf("initialize cluster PGP node: %v", err)
		}
	}
	secondPair, err := security.GeneratePGPKeyPair("redxt", "security@example.test", installationSecret, time.Now().UTC())
	if err != nil {
		t.Fatalf("Generate rotated PGP keypair: %v", err)
	}
	secondEncrypted, err := encryptClusterPGP(cfg, secondPair.Public, secondPair.PrivateEncrypted)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.WritePGPSecretPair(ctx, db, secondEncrypted[clusterPGPPublicKey], secondEncrypted[clusterPGPPrivateKey]); err != nil {
		t.Fatalf("WritePGPSecretPair rotation: %v", err)
	}
	for _, node := range []*Server{firstNode, secondNode} {
		if err := node.syncClusterPGPSecrets(ctx); err != nil {
			t.Fatalf("synchronize rotated keypair: %v", err)
		}
		_, publicPath, _ := security.PGPKeyPaths(node.Paths.Config)
		public, err := os.ReadFile(publicPath)
		if err != nil || string(public) != secondPair.Public {
			t.Fatalf("node did not receive rotated PGP key: read error=%v", err)
		}
	}
	if _, err := database.WritePGPSecretPair(ctx, db, "", ""); err != nil {
		t.Fatalf("WritePGPSecretPair removal: %v", err)
	}
	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
		`INSERT INTO security_keypair (id, fingerprint, created_at, expires_at, revoked) VALUES (1, ?, ?, ?, 1) ON CONFLICT (id) DO UPDATE SET revoked = 1`,
		secondPair.Fingerprint, database.FormatTime(time.Now().UTC()), database.FormatTime(time.Now().UTC())); err != nil {
		t.Fatalf("mark PGP keypair revoked: %v", err)
	}
	for _, node := range []*Server{firstNode, secondNode} {
		if err := node.syncClusterPGPSecrets(ctx); err != nil {
			t.Fatalf("synchronize PGP keypair removal: %v", err)
		}
		_, publicPath, privatePath := security.PGPKeyPaths(node.Paths.Config)
		for _, path := range []string{publicPath, privatePath} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("removed PGP key path %q stat error = %v, want not-exist", path, err)
			}
		}
	}
}
