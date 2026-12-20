package rotation

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
)

func TestRotateEncryptionKeyStagesPersistsReencryptsAndAudits(t *testing.T) {
	ctx := context.Background()
	cfg, serverDB, usersDB, oldCipher := newEncryptionRotationFixture(t)
	plaintext := "notification-channel-secret"
	ciphertext, err := oldCipher.EncryptString(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serverDB.Exec(`INSERT INTO notification_channels (name, type, credentials) VALUES ('rotation-test', 'test', ?)`, ciphertext); err != nil {
		t.Fatal(err)
	}
	var auditEvent string
	var auditDetails map[string]any
	service := Service{
		Config: cfg, ServerDB: serverDB, UsersDB: usersDB,
		Audit: func(event string, details map[string]any) {
			auditEvent = event
			auditDetails = details
		},
	}
	result, err := service.RotateEncryptionKey(ctx, Request{
		Reason: "scheduled security key refresh", Actor: "admin:operator", IP: "192.0.2.40",
	})
	if err != nil {
		t.Fatalf("rotate encryption key: %v", err)
	}
	if result.NewVersion != 2 || cfg.Server.Security.EncryptionKeyVersion != 2 {
		t.Fatalf("rotation version = %d, config version = %d, want 2", result.NewVersion, cfg.Server.Security.EncryptionKeyVersion)
	}
	newCipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, cfg.Server.Security.EncryptionKeyVersion)
	if err != nil {
		t.Fatal(err)
	}
	var rotated string
	if err := serverDB.QueryRow(`SELECT credentials FROM notification_channels WHERE name = 'rotation-test'`).Scan(&rotated); err != nil {
		t.Fatal(err)
	}
	if got, err := newCipher.DecryptString(rotated); err != nil || got != plaintext {
		t.Fatalf("rotated channel credential = %q, %v", got, err)
	}
	wrapped, _, _, err := database.GetSecret(ctx, serverDB, "encryption_key_previous")
	if err != nil {
		t.Fatalf("read wrapped previous key: %v", err)
	}
	previousCipher, err := security.UnwrapPreviousEncryptionKey(wrapped, newCipher)
	if err != nil || previousCipher.Version() != oldCipher.Version() {
		t.Fatalf("unwrap previous key version: %v", err)
	}
	if !result.PreviousUntil.After(time.Now()) || result.ServerRows != 1 {
		t.Fatalf("rotation result = %+v, want a live grace period and one re-encrypted row", result)
	}
	if auditEvent != "security.encryption_key_rotated" || auditDetails["reason"] != "scheduled security key refresh" || auditDetails["actor"] != "admin:operator" || auditDetails["ip"] != "192.0.2.40" {
		t.Fatalf("rotation audit = %q, %#v", auditEvent, auditDetails)
	}
	if _, _, exists, err := cfg.StagedEncryptionKey(); err != nil || exists {
		t.Fatalf("staged key remains after successful rotation: exists = %t, error = %v", exists, err)
	}
}

func TestRotateEncryptionKeyRefusesDegradedClusterBeforeStaging(t *testing.T) {
	ctx := context.Background()
	cfg, serverDB, usersDB, _ := newEncryptionRotationFixture(t)
	now := time.Now().UTC()
	if _, err := serverDB.Exec(`INSERT INTO cluster_nodes (node_id, last_seen, joined_at) VALUES ('degraded-node', ?, ?)`, database.FormatTime(now.Add(-database.HeartbeatTimeout-time.Second)), database.FormatTime(now)); err != nil {
		t.Fatal(err)
	}
	service := Service{Config: cfg, ServerDB: serverDB, UsersDB: usersDB, Audit: func(string, map[string]any) {}}
	_, err := service.RotateEncryptionKey(ctx, Request{
		Reason: "scheduled security key refresh", Actor: "cli:root", IP: "local",
	})
	if !errors.Is(err, database.ErrClusterDegraded) {
		t.Fatalf("degraded-cluster rotation error = %v, want ErrClusterDegraded", err)
	}
	if _, _, exists, err := cfg.StagedEncryptionKey(); err != nil || exists {
		t.Fatalf("degraded-cluster refusal left staged key: exists = %t, error = %v", exists, err)
	}
	if cfg.Server.Security.EncryptionKeyVersion != 1 {
		t.Fatalf("degraded-cluster refusal changed key version to %d", cfg.Server.Security.EncryptionKeyVersion)
	}
}

func TestRotateInstallationSecretReencryptsPGPAndKeepsGraceValue(t *testing.T) {
	ctx := context.Background()
	cfg, serverDB, usersDB, _ := newEncryptionRotationFixture(t)
	oldValue := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	if _, _, err := database.EnsureSecret(ctx, serverDB, security.SecretInstallation, func() (string, error) { return oldValue, nil }); err != nil {
		t.Fatalf("ensure installation secret: %v", err)
	}
	oldSecret, err := security.DecodeSecret(security.SecretInstallation, oldValue, 1)
	if err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Dir(cfg.Path())
	pair, err := security.GeneratePGPKeyPair("redxt", "security@example.test", oldSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := security.WritePGPKeyPair(configDir, pair); err != nil {
		t.Fatal(err)
	}
	var audited string
	service := Service{Config: cfg, ServerDB: serverDB, UsersDB: usersDB, Audit: func(event string, _ map[string]any) { audited = event }}
	result, err := service.RotateInstallationSecret(ctx, Request{Reason: "planned installation secret rotation", Actor: "admin:operator", IP: "192.0.2.10"})
	if err != nil {
		t.Fatalf("RotateInstallationSecret: %v", err)
	}
	newValue, newVersion, _, err := database.GetSecret(ctx, serverDB, security.SecretInstallation)
	if err != nil || newVersion != 2 || newValue == oldValue {
		t.Fatalf("current installation secret = (%q, %d, %v), want a new v2 secret", newValue, newVersion, err)
	}
	newSecret, err := security.DecodeSecret(security.SecretInstallation, newValue, newVersion)
	if err != nil {
		t.Fatal(err)
	}
	previous, _, _, err := database.GetSecret(ctx, serverDB, security.SecretInstallation+"_previous")
	if err != nil || previous != oldValue {
		t.Fatalf("previous installation secret = (%q, %v), want original value", previous, err)
	}
	privateEncrypted, err := security.ReadPGPPrivateEncrypted(configDir)
	if err != nil {
		t.Fatal(err)
	}
	private, err := security.DecryptPGPPrivateKey(privateEncrypted, newSecret)
	if err != nil {
		t.Fatalf("decrypt re-encrypted PGP private key: %v", err)
	}
	fingerprint, err := security.PGPFingerprint(private)
	if err != nil || fingerprint != pair.Fingerprint {
		t.Fatalf("re-encrypted PGP fingerprint = %q, %v; want %q", fingerprint, err, pair.Fingerprint)
	}
	if audited != "security.installation_secret_rotated" || result.NewVersion != 2 || !result.PreviousUntil.After(time.Now()) {
		t.Fatalf("rotation result/audit = %+v, %q", result, audited)
	}
	if _, err := service.RotateInstallationSecret(ctx, Request{Reason: "another planned rotation", Actor: "admin:operator", IP: "192.0.2.10"}); !errors.Is(err, database.ErrPreviousSecretExists) {
		t.Fatalf("second rotation error = %v, want previous-secret refusal", err)
	}
}

func TestRecoverInstallationSecretRotationActivatesCommittedPGPStage(t *testing.T) {
	ctx := context.Background()
	cfg, serverDB, usersDB, _ := newEncryptionRotationFixture(t)
	oldValue := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	if _, _, err := database.EnsureSecret(ctx, serverDB, security.SecretInstallation, func() (string, error) { return oldValue, nil }); err != nil {
		t.Fatal(err)
	}
	oldSecret, _ := security.DecodeSecret(security.SecretInstallation, oldValue, 1)
	pair, err := security.GeneratePGPKeyPair("redxt", "security@example.test", oldSecret, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	configDir := filepath.Dir(cfg.Path())
	if err := security.WritePGPKeyPair(configDir, pair); err != nil {
		t.Fatal(err)
	}
	newValue := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU="
	newSecret, err := security.DecodeSecret(security.SecretInstallation, newValue, 2)
	if err != nil {
		t.Fatal(err)
	}
	if staged, err := security.StagePGPPrivateKeyRotation(configDir, oldSecret, newSecret); err != nil || !staged {
		t.Fatalf("stage PGP secret rotation = (%v, %v)", staged, err)
	}
	if err := database.RotateSecretWithPrevious(ctx, serverDB, security.SecretInstallation, 1, newValue, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	service := Service{Config: cfg, ServerDB: serverDB, UsersDB: usersDB}
	changed, err := service.RecoverInstallationSecretRotation(ctx)
	if err != nil || !changed {
		t.Fatalf("RecoverInstallationSecretRotation = (%v, %v), want true", changed, err)
	}
	privateEncrypted, err := security.ReadPGPPrivateEncrypted(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := security.DecryptPGPPrivateKey(privateEncrypted, newSecret); err != nil {
		t.Fatalf("recovered PGP private key does not use new secret: %v", err)
	}
}

func TestRotateEncryptionKeyRejectsInvalidRequestAndExistingGraceKey(t *testing.T) {
	ctx := context.Background()
	cfg, serverDB, usersDB, _ := newEncryptionRotationFixture(t)
	service := Service{Config: cfg, ServerDB: serverDB, UsersDB: usersDB, Audit: func(string, map[string]any) {}}
	if _, err := service.RotateEncryptionKey(ctx, Request{Reason: "too short", Actor: "cli:root", IP: "local"}); !errors.Is(err, ErrInvalidRotationRequest) {
		t.Fatalf("short-reason rotation error = %v, want ErrInvalidRotationRequest", err)
	}
	if err := database.StorePreviousEncryptionKey(ctx, serverDB, "existing-wrapped-key", time.Now().Add(security.EncryptionKeyGrace)); err != nil {
		t.Fatal(err)
	}
	if _, err := service.RotateEncryptionKey(ctx, Request{
		Reason: "scheduled security key refresh", Actor: "cli:root", IP: "local",
	}); !errors.Is(err, database.ErrPreviousEncryptionKeyExists) {
		t.Fatalf("existing grace-key rotation error = %v, want ErrPreviousEncryptionKeyExists", err)
	}
	if _, _, exists, err := cfg.StagedEncryptionKey(); err != nil || exists {
		t.Fatalf("existing grace-key refusal left staged key: exists = %t, error = %v", exists, err)
	}
}

func TestRecoverEncryptionKeyRotationResumesEveryDurableStage(t *testing.T) {
	for _, phase := range []string{"staged", "previous-key-stored", "activated"} {
		t.Run(phase, func(t *testing.T) {
			ctx := context.Background()
			cfg, serverDB, usersDB, oldCipher := newEncryptionRotationFixture(t)
			sealed, err := oldCipher.EncryptString("recovery-secret")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := serverDB.Exec(`INSERT INTO notification_channels (name, type, credentials) VALUES ('recovery-test', 'test', ?)`, sealed); err != nil {
				t.Fatal(err)
			}
			newKey, err := security.GenerateEncryptionKey()
			if err != nil {
				t.Fatal(err)
			}
			newCipher, err := security.NewCipher(newKey, 2)
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.StageEncryptionKey(newKey, 2); err != nil {
				t.Fatal(err)
			}
			if phase != "staged" {
				wrapped, err := security.WrapPreviousEncryptionKey(cfg.Server.Security.EncryptionKey, newCipher)
				if err != nil {
					t.Fatal(err)
				}
				if err := database.StorePreviousEncryptionKey(ctx, serverDB, wrapped, time.Now().Add(security.EncryptionKeyGrace)); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "activated" {
				if err := cfg.ActivateStagedEncryptionKey(); err != nil {
					t.Fatal(err)
				}
			}
			service := Service{Config: cfg, ServerDB: serverDB, UsersDB: usersDB}
			ring, result, err := service.RecoverEncryptionKeyRotation(ctx)
			if err != nil {
				t.Fatalf("recover key rotation: %v", err)
			}
			if ring.Current().Version() != 2 || cfg.Server.Security.EncryptionKeyVersion != 2 || result.ServerRows != 1 {
				t.Fatalf("recovery = version %d, config version %d, result %+v", ring.Current().Version(), cfg.Server.Security.EncryptionKeyVersion, result)
			}
			var recovered string
			if err := serverDB.QueryRow(`SELECT credentials FROM notification_channels WHERE name = 'recovery-test'`).Scan(&recovered); err != nil {
				t.Fatal(err)
			}
			if got, err := ring.DecryptString(recovered); err != nil || got != "recovery-secret" {
				t.Fatalf("recovered ciphertext = %q, %v", got, err)
			}
		})
	}
}

func TestRecoverEncryptionKeyRotationWaitsForDegradedCluster(t *testing.T) {
	ctx := context.Background()
	cfg, serverDB, usersDB, _ := newEncryptionRotationFixture(t)
	newKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.StageEncryptionKey(newKey, 2); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := serverDB.Exec(`INSERT INTO cluster_nodes (node_id, last_seen, joined_at) VALUES ('degraded-node', ?, ?)`, database.FormatTime(now.Add(-database.HeartbeatTimeout-time.Second)), database.FormatTime(now)); err != nil {
		t.Fatal(err)
	}
	service := Service{Config: cfg, ServerDB: serverDB, UsersDB: usersDB}
	ring, result, err := service.RecoverEncryptionKeyRotation(ctx)
	if err != nil {
		t.Fatalf("degraded recovery check: %v", err)
	}
	if ring.Current().Version() != 1 || result.NewVersion != 0 || cfg.Server.Security.EncryptionKeyVersion != 1 {
		t.Fatalf("degraded recovery advanced key state: ring=%d result=%+v config=%d", ring.Current().Version(), result, cfg.Server.Security.EncryptionKeyVersion)
	}
	if _, _, exists, err := cfg.StagedEncryptionKey(); err != nil || !exists {
		t.Fatalf("degraded recovery removed staged key: exists = %t, error = %v", exists, err)
	}
}

func newEncryptionRotationFixture(t *testing.T) (*config.Config, *database.DB, *database.DB, *security.Cipher) {
	t.Helper()
	ctx := context.Background()
	configDir := t.TempDir()
	cfg, err := config.Load(paths.Paths{Config: configDir, ConfigFile: filepath.Join(configDir, "server.yml")})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	oldKey, err := security.GenerateEncryptionKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Server.Security.EncryptionKey = oldKey
	cfg.Server.Security.EncryptionKeyVersion = 1
	if err := cfg.Save(); err != nil {
		t.Fatalf("save config: %v", err)
	}
	oldCipher, err := security.NewCipher(oldKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	databaseDir := filepath.Join(t.TempDir(), "db")
	serverDB, err := database.OpenServer(config.Database{}, databaseDir)
	if err != nil {
		t.Fatalf("open server database: %v", err)
	}
	t.Cleanup(func() { _ = serverDB.Close() })
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		t.Fatalf("ensure server schema: %v", err)
	}
	usersDB, err := database.OpenUsers(config.Database{}, databaseDir)
	if err != nil {
		t.Fatalf("open users database: %v", err)
	}
	t.Cleanup(func() { _ = usersDB.Close() })
	if err := database.EnsureUsersSchema(ctx, usersDB); err != nil {
		t.Fatalf("ensure users schema: %v", err)
	}
	return cfg, serverDB, usersDB, oldCipher
}
