package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPGPKeyGenerationAndEncryptedPrivateKeyRoundTrip(t *testing.T) {
	installation, err := DecodeSecret(SecretInstallation, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	key, err := GeneratePGPKeyPair("redxt", "security@example.test", installation, now)
	if err != nil {
		t.Fatalf("GeneratePGPKeyPair: %v", err)
	}
	if len(key.Fingerprint) != 40 || !strings.Contains(key.Public, "BEGIN PGP PUBLIC KEY BLOCK") || key.CreatedAt != now || !key.ExpiresAt.Equal(now.AddDate(2, 0, 0)) {
		t.Fatalf("unexpected generated key metadata: fingerprint=%q created=%s expires=%s", key.Fingerprint, key.CreatedAt, key.ExpiresAt)
	}
	private, err := DecryptPGPPrivateKey(key.PrivateEncrypted, installation)
	if err != nil {
		t.Fatalf("DecryptPGPPrivateKey: %v", err)
	}
	message, err := EncryptPGP(key.Public, "private report body")
	if err != nil {
		t.Fatalf("EncryptPGP: %v", err)
	}
	plain, err := DecryptPGP(private, message)
	if err != nil {
		t.Fatalf("DecryptPGP: %v", err)
	}
	if plain != "private report body" {
		t.Fatalf("decrypted body = %q", plain)
	}
}

func TestValidatePGPPublicKeyRejectsPrivateMaterial(t *testing.T) {
	installation, err := DecodeSecret(SecretInstallation, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", 1)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := GeneratePGPKeyPair("redxt", "security@example.test", installation, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePGPPublicKey(pair.Public); err != nil {
		t.Fatalf("public key rejected: %v", err)
	}
	private, err := DecryptPGPPrivateKey(pair.PrivateEncrypted, installation)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidatePGPPublicKey(private); err == nil {
		t.Fatal("private key material accepted as a public key")
	}
}

func TestPGPPrivateKeyEncryptionRejectsTampering(t *testing.T) {
	installation, err := DecodeSecret(SecretInstallation, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", 1)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := EncryptPGPPrivateKey("private key", installation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptPGPPrivateKey(encrypted+"x", installation); err == nil {
		t.Fatal("tampered private key ciphertext was accepted")
	}
}

func TestPGPPrivateKeyRotationStageAndRecovery(t *testing.T) {
	previous, err := DecodeSecret(SecretInstallation, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", 1)
	if err != nil {
		t.Fatal(err)
	}
	current, err := DecodeSecret(SecretInstallation, "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU=", 2)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := GeneratePGPKeyPair("redxt", "security@example.test", previous, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	if err := WritePGPKeyPair(configDir, pair); err != nil {
		t.Fatal(err)
	}
	staged, err := StagePGPPrivateKeyRotation(configDir, previous, current)
	if err != nil || !staged {
		t.Fatalf("StagePGPPrivateKeyRotation = (%v, %v), want true", staged, err)
	}
	active, err := ReadPGPPrivateEncrypted(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptPGPPrivateKey(active, previous); err != nil {
		t.Fatalf("staging changed the active private key: %v", err)
	}
	if changed, err := RecoverPGPPrivateKeyRotation(configDir, current, &previous); err != nil || !changed {
		t.Fatalf("RecoverPGPPrivateKeyRotation(stage) = (%v, %v), want true", changed, err)
	}
	active, err = ReadPGPPrivateEncrypted(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptPGPPrivateKey(active, current); err != nil {
		t.Fatalf("activated private key does not use current secret: %v", err)
	}

	if err := WritePGPKeyPair(configDir, pair); err != nil {
		t.Fatal(err)
	}
	previous.ExpiresAt = time.Now().UTC().Add(time.Hour)
	if changed, err := RecoverPGPPrivateKeyRotation(configDir, current, &previous); err != nil || !changed {
		t.Fatalf("RecoverPGPPrivateKeyRotation(active old file) = (%v, %v), want true", changed, err)
	}
	active, err = ReadPGPPrivateEncrypted(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptPGPPrivateKey(active, current); err != nil {
		t.Fatalf("recovered private key does not use current secret: %v", err)
	}
}

func TestPGPRotationCertificationAndCrashRecovery(t *testing.T) {
	installation, err := DecodeSecret(SecretInstallation, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	oldPair, err := GeneratePGPKeyPair("redxt", "security@example.test", installation, now)
	if err != nil {
		t.Fatal(err)
	}
	oldPrivate, err := DecryptPGPPrivateKey(oldPair.PrivateEncrypted, installation)
	if err != nil {
		t.Fatal(err)
	}
	newPair, err := GeneratePGPKeyPair("redxt", "security@example.test", installation, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	signedPublic, err := SignPGPPublicKey(newPair.Public, oldPrivate, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("SignPGPPublicKey: %v", err)
	}
	if fingerprint, err := PGPFingerprint(signedPublic); err != nil || fingerprint != newPair.Fingerprint {
		t.Fatalf("signed key fingerprint = %q, err %v", fingerprint, err)
	}
	newPair.Public = signedPublic
	configDir := t.TempDir()
	if err := WritePGPKeyPair(configDir, oldPair); err != nil {
		t.Fatal(err)
	}
	if err := WritePGPStagedKeyPair(configDir, newPair); err != nil {
		t.Fatal(err)
	}
	if err := RecoverPGPStagedKeyPair(configDir, newPair.Fingerprint); err != nil {
		t.Fatalf("RecoverPGPStagedKeyPair: %v", err)
	}
	activePublic, err := ReadPGPPublic(configDir)
	if err != nil {
		t.Fatal(err)
	}
	if fingerprint, err := PGPFingerprint(activePublic); err != nil || fingerprint != newPair.Fingerprint {
		t.Fatalf("active key fingerprint = %q, err %v", fingerprint, err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "security", "pgp.priv.old.asc.enc")); err != nil {
		t.Fatalf("old private key not preserved: %v", err)
	}
}

func TestImportPGPKeyPairValidatesIdentityAndSealsPrivateKey(t *testing.T) {
	installation, err := DecodeSecret(SecretInstallation, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	original, err := GeneratePGPKeyPair("redxt", "security@example.test", installation, now)
	if err != nil {
		t.Fatal(err)
	}
	private, err := DecryptPGPPrivateKey(original.PrivateEncrypted, installation)
	if err != nil {
		t.Fatal(err)
	}
	foundIdentity, err := ImportedPGPIdentity(private, now.Add(time.Minute))
	if err != nil || foundIdentity != "redxt Security <security@example.test>" {
		t.Fatalf("ImportedPGPIdentity() = %q, %v", foundIdentity, err)
	}
	imported, matches, err := ImportPGPKeyPair(private, "redxt Security <security@example.test>", false, installation, now.Add(time.Minute))
	if err != nil || !matches {
		t.Fatalf("ImportPGPKeyPair matched=%v, err=%v", matches, err)
	}
	if imported.Fingerprint != original.Fingerprint || imported.PrivateEncrypted == private {
		t.Fatal("import did not preserve fingerprint and encrypt private key")
	}
	if _, matches, err := ImportPGPKeyPair(private, "other Security <security@example.test>", false, installation, now); err != nil || matches {
		t.Fatalf("mismatched import matched=%v, err=%v", matches, err)
	}
}

func TestDeletePGPKeyPairRemovesActiveStagedAndRetiredKeys(t *testing.T) {
	configDir := t.TempDir()
	directory, publicPath, privatePath := PGPKeyPaths(configDir)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	paths := []string{publicPath, privatePath, publicPath + ".new", privatePath + ".new", filepath.Join(directory, "pgp.priv.old.asc.enc")}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("key material"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := DeletePGPKeyPair(configDir); err != nil {
		t.Fatalf("DeletePGPKeyPair: %v", err)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("key file %q remains after deletion (stat error %v)", path, err)
		}
	}
}
