package security

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

const pgpPrivateKeyPurpose = "redxt/security/pgp-private-key/v1"

// PGPKeyPair is one armored public key and its encrypted armored private key.
type PGPKeyPair struct {
	Public           string
	PrivateEncrypted string
	Fingerprint      string
	CreatedAt        time.Time
	ExpiresAt        time.Time
}

// PGPKeyPaths resolves the security key files below the configured directory.
func PGPKeyPaths(configDir string) (directory, publicPath, privatePath string) {
	directory = filepath.Join(configDir, "security")
	return directory, filepath.Join(directory, "pgp.pub.asc"), filepath.Join(directory, "pgp.priv.asc.enc")
}

// WritePGPKeyPair atomically installs both generated key files with private
// permissions on the encrypted private-key material.
func WritePGPKeyPair(configDir string, pair PGPKeyPair) error {
	keys, err := openpgp.ReadArmoredKeyRing(strings.NewReader(pair.Public))
	if err != nil || len(keys) == 0 || strings.ToUpper(hex.EncodeToString(keys[0].PrimaryKey.Fingerprint)) != pair.Fingerprint {
		return fmt.Errorf("security: invalid generated OpenPGP public key")
	}
	directory, publicPath, privatePath := PGPKeyPaths(configDir)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("security: create OpenPGP key directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("security: secure OpenPGP key directory: %w", err)
	}
	if err := atomicPrivateFile(publicPath, []byte(pair.Public), 0o644); err != nil {
		return err
	}
	if err := atomicPrivateFile(privatePath, []byte(pair.PrivateEncrypted), 0o600); err != nil {
		return err
	}
	return nil
}

// WritePGPStagedKeyPair writes the rotation candidates beside the active keys.
func WritePGPStagedKeyPair(configDir string, pair PGPKeyPair) error {
	directory, publicPath, privatePath := PGPKeyPaths(configDir)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return err
	}
	if err := atomicPrivateFile(publicPath+".new", []byte(pair.Public), 0o644); err != nil {
		return err
	}
	if err := atomicPrivateFile(privatePath+".new", []byte(pair.PrivateEncrypted), 0o600); err != nil {
		_ = os.Remove(publicPath + ".new")
		return err
	}
	return nil
}

// RemovePGPStagedKeyPair discards an uncommitted rotation candidate.
func RemovePGPStagedKeyPair(configDir string) error {
	_, publicPath, privatePath := PGPKeyPaths(configDir)
	for _, path := range []string{publicPath + ".new", privatePath + ".new"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// RecoverPGPStagedKeyPair completes a committed rotation or discards an
// uncommitted stage. The database fingerprint is the transaction marker.
func RecoverPGPStagedKeyPair(configDir, committedFingerprint string) error {
	directory, publicPath, privatePath := PGPKeyPaths(configDir)
	stagedPublic, stagedPrivate := publicPath+".new", privatePath+".new"
	_, publicErr := os.Stat(stagedPublic)
	_, privateErr := os.Stat(stagedPrivate)
	if os.IsNotExist(publicErr) && os.IsNotExist(privateErr) {
		return nil
	}
	if publicErr != nil && !os.IsNotExist(publicErr) {
		return publicErr
	}
	if privateErr != nil && !os.IsNotExist(privateErr) {
		return privateErr
	}
	stagedFingerprint := ""
	if publicErr == nil {
		public, err := os.ReadFile(stagedPublic)
		if err != nil {
			return err
		}
		stagedFingerprint, err = PGPFingerprint(string(public))
		if err != nil {
			return err
		}
	}
	if stagedFingerprint != "" && stagedFingerprint != committedFingerprint {
		if err := os.Remove(stagedPublic); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Remove(stagedPrivate); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if stagedFingerprint != "" && privateErr != nil {
		return fmt.Errorf("security: committed OpenPGP rotation is missing its staged private key")
	}
	activeFingerprint := ""
	if public, err := os.ReadFile(publicPath); err == nil {
		activeFingerprint, _ = PGPFingerprint(string(public))
	} else if !os.IsNotExist(err) {
		return err
	}
	if stagedFingerprint == "" && activeFingerprint != committedFingerprint {
		return fmt.Errorf("security: committed OpenPGP rotation has no matching public key")
	}
	if stagedFingerprint != "" {
		if err := os.Remove(publicPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Rename(stagedPublic, publicPath); err != nil {
			return err
		}
	}
	if privateErr == nil {
		oldPath := filepath.Join(directory, "pgp.priv.old.asc.enc")
		if _, err := os.Stat(privatePath); err == nil {
			if err := os.Remove(oldPath); err != nil && !os.IsNotExist(err) {
				return err
			}
			if err := os.Rename(privatePath, oldPath); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := os.Rename(stagedPrivate, privatePath); err != nil {
			return err
		}
	} else if _, err := os.Stat(privatePath); err != nil {
		return fmt.Errorf("security: committed OpenPGP rotation has no active private key: %w", err)
	}
	directoryFile, err := os.Open(directory)
	if err != nil {
		return err
	}
	if err := directoryFile.Sync(); err != nil {
		_ = directoryFile.Close()
		return err
	}
	return directoryFile.Close()
}

// ReadPGPPublic returns the ASCII-armored public key, or os.ErrNotExist when
// the installation has no project keypair.
func ReadPGPPublic(configDir string) (string, error) {
	_, publicPath, _ := PGPKeyPaths(configDir)
	content, err := os.ReadFile(publicPath)
	if err != nil {
		return "", err
	}
	return string(content), nil
}

// ReadPGPPrivateEncrypted returns the encrypted private-key file contents.
func ReadPGPPrivateEncrypted(configDir string) (string, error) {
	_, _, privatePath := PGPKeyPaths(configDir)
	content, err := os.ReadFile(privatePath)
	if err != nil {
		return "", err
	}
	return string(content), nil
}

// StagePGPPrivateKeyRotation re-encrypts the installed private key into a
// synced owner-only sibling file without replacing the active ciphertext.
func StagePGPPrivateKeyRotation(configDir string, previous, current Secret) (bool, error) {
	_, publicPath, privatePath := PGPKeyPaths(configDir)
	active, err := os.ReadFile(privatePath)
	if os.IsNotExist(err) {
		if _, publicErr := os.Stat(publicPath); publicErr == nil {
			return false, fmt.Errorf("security: OpenPGP keypair is incomplete")
		} else if !os.IsNotExist(publicErr) {
			return false, publicErr
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := os.Stat(publicPath); err != nil {
		return false, fmt.Errorf("security: OpenPGP keypair is incomplete: %w", err)
	}
	stagedPath := privatePath + ".new"
	if _, err := os.Lstat(stagedPath); err == nil {
		return false, fmt.Errorf("security: staged OpenPGP private key already exists")
	} else if !os.IsNotExist(err) {
		return false, err
	}
	private, err := DecryptPGPPrivateKey(string(active), previous)
	if err != nil {
		return false, err
	}
	staged, err := EncryptPGPPrivateKey(private, current)
	if err != nil {
		return false, err
	}
	if err := atomicPrivateFile(stagedPath, []byte(staged), 0o600); err != nil {
		return false, err
	}
	return true, nil
}

// ActivatePGPPrivateKeyRotation atomically installs the staged ciphertext.
func ActivatePGPPrivateKeyRotation(configDir string) error {
	_, _, privatePath := PGPKeyPaths(configDir)
	return replacePGPPrivateKeyStage(privatePath)
}

// RecoverPGPPrivateKeyRotation finishes a valid new-key stage or re-encrypts
// an active old-key file after a crash between database and file updates.
func RecoverPGPPrivateKeyRotation(configDir string, current Secret, previous *Secret) (bool, error) {
	_, _, privatePath := PGPKeyPaths(configDir)
	stagedPath := privatePath + ".new"
	staged, err := os.ReadFile(stagedPath)
	if err == nil {
		if _, err := DecryptPGPPrivateKey(string(staged), current); err != nil {
			if previous == nil {
				if cleanupErr := DiscardPGPPrivateKeyRotation(configDir); cleanupErr != nil {
					return false, cleanupErr
				}
				return false, nil
			}
			return false, fmt.Errorf("security: staged OpenPGP private key does not match the current installation secret")
		}
		if err := replacePGPPrivateKeyStage(privatePath); err != nil {
			return false, err
		}
		return true, nil
	}
	if !os.IsNotExist(err) {
		return false, err
	}
	active, err := os.ReadFile(privatePath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := DecryptPGPPrivateKey(string(active), current); err == nil {
		return false, nil
	}
	if previous == nil || previous.Expired(time.Now().UTC()) {
		return false, fmt.Errorf("security: OpenPGP private key cannot be opened with active installation secret")
	}
	private, err := DecryptPGPPrivateKey(string(active), *previous)
	if err != nil {
		return false, fmt.Errorf("security: OpenPGP private key cannot be opened with current or previous installation secret")
	}
	replacement, err := EncryptPGPPrivateKey(private, current)
	if err != nil {
		return false, err
	}
	if err := atomicPrivateFile(privatePath, []byte(replacement), 0o600); err != nil {
		return false, err
	}
	return true, nil
}

// DiscardPGPPrivateKeyRotation removes only the pending encrypted sibling.
func DiscardPGPPrivateKeyRotation(configDir string) error {
	_, _, privatePath := PGPKeyPaths(configDir)
	if err := os.Remove(privatePath + ".new"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func replacePGPPrivateKeyStage(privatePath string) error {
	stagedPath := privatePath + ".new"
	if err := os.Rename(stagedPath, privatePath); err != nil {
		return fmt.Errorf("security: activate staged OpenPGP private key: %w", err)
	}
	directory, err := os.Open(filepath.Dir(privatePath))
	if err != nil {
		return err
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return err
	}
	return directory.Close()
}

// PGPFingerprint parses an ASCII-armored public key and returns its v4
// fingerprint as uppercase hexadecimal without spaces.
func PGPFingerprint(armored string) (string, error) {
	keys, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil || len(keys) == 0 {
		return "", fmt.Errorf("security: invalid OpenPGP public key")
	}
	return strings.ToUpper(hex.EncodeToString(keys[0].PrimaryKey.Fingerprint)), nil
}

// SignPGPPublicKey adds a certification from the active project key to the
// new key's identity, preserving a verifiable continuity link during rotation.
func SignPGPPublicKey(newPublic, oldPrivate string, now time.Time) (string, error) {
	newEntities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(newPublic))
	if err != nil || len(newEntities) == 0 {
		return "", fmt.Errorf("security: invalid new OpenPGP key")
	}
	oldEntities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(oldPrivate))
	if err != nil || len(oldEntities) == 0 {
		return "", fmt.Errorf("security: invalid active OpenPGP private key")
	}
	if err := oldEntities[0].DecryptPrivateKeys(nil); err != nil {
		return "", fmt.Errorf("security: unlock active OpenPGP private key: %w", err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	config := &packet.Config{Time: func() time.Time { return now }}
	var identity string
	for userID := range newEntities[0].Identities {
		identity = userID
		break
	}
	if identity == "" {
		return "", fmt.Errorf("security: new OpenPGP key has no identity")
	}
	if err := newEntities[0].SignIdentity(identity, oldEntities[0], config); err != nil {
		return "", fmt.Errorf("security: sign rotated OpenPGP key: %w", err)
	}
	var output bytes.Buffer
	writer, err := armor.Encode(&output, openpgp.PublicKeyType, nil)
	if err != nil {
		return "", err
	}
	if err := newEntities[0].Serialize(writer); err != nil {
		_ = writer.Close()
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	return output.String(), nil
}

// DeletePGPKeyPair removes the active, staged, and retired private-key files
// and syncs the containing directory so deletion is durable across a crash.
func DeletePGPKeyPair(configDir string) error {
	directory, publicPath, privatePath := PGPKeyPaths(configDir)
	for _, path := range []string{publicPath, privatePath, publicPath + ".new", privatePath + ".new", filepath.Join(directory, "pgp.priv.old.asc.enc")} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("security: remove OpenPGP key file: %w", err)
		}
	}
	directoryFile, err := os.Open(directory)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("security: open OpenPGP key directory: %w", err)
	}
	if err := directoryFile.Sync(); err != nil {
		_ = directoryFile.Close()
		return fmt.Errorf("security: sync OpenPGP key directory: %w", err)
	}
	if err := directoryFile.Close(); err != nil {
		return fmt.Errorf("security: close OpenPGP key directory: %w", err)
	}
	return nil
}

func atomicPrivateFile(path string, content []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".pgp-*.tmp")
	if err != nil {
		return fmt.Errorf("security: stage OpenPGP key file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("security: set OpenPGP key file permissions: %w", err)
	}
	if _, err := temporary.Write(content); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("security: write OpenPGP key file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("security: sync OpenPGP key file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("security: close OpenPGP key file: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("security: install OpenPGP key file: %w", err)
	}
	directoryFile, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("security: open OpenPGP key directory: %w", err)
	}
	if err := directoryFile.Sync(); err != nil {
		_ = directoryFile.Close()
		return fmt.Errorf("security: sync OpenPGP key directory: %w", err)
	}
	if err := directoryFile.Close(); err != nil {
		return fmt.Errorf("security: close OpenPGP key directory: %w", err)
	}
	return nil
}

// GeneratePGPKeyPair creates the Ed25519 + Curve25519 OpenPGP identity used by
// the coordinated-disclosure feature, then seals the private key under a key
// derived from installation_secret.
func GeneratePGPKeyPair(appName, securityContact string, installationSecret Secret, now time.Time) (PGPKeyPair, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.TrimSpace(appName) == "" || strings.TrimSpace(securityContact) == "" || strings.ContainsAny(securityContact, "()<>\x00") {
		return PGPKeyPair{}, fmt.Errorf("security: invalid OpenPGP identity")
	}
	expiresAt := now.AddDate(2, 0, 0)
	lifetime := uint32(expiresAt.Sub(now).Seconds())
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519, Curve: packet.Curve25519, KeyLifetimeSecs: lifetime, V6Keys: false, Time: func() time.Time { return now }}
	entity, err := openpgp.NewEntity(appName+" Security", "", securityContact, cfg)
	if err != nil {
		return PGPKeyPair{}, fmt.Errorf("security: generate OpenPGP keypair: %w", err)
	}
	var public, private bytes.Buffer
	armoredPublic, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		return PGPKeyPair{}, err
	}
	if err := entity.Serialize(armoredPublic); err != nil {
		return PGPKeyPair{}, fmt.Errorf("security: serialize OpenPGP public key: %w", err)
	}
	if err := armoredPublic.Close(); err != nil {
		return PGPKeyPair{}, err
	}
	armoredPrivate, err := armor.Encode(&private, openpgp.PrivateKeyType, nil)
	if err != nil {
		return PGPKeyPair{}, err
	}
	if err := entity.SerializePrivate(armoredPrivate, cfg); err != nil {
		return PGPKeyPair{}, fmt.Errorf("security: serialize OpenPGP private key: %w", err)
	}
	if err := armoredPrivate.Close(); err != nil {
		return PGPKeyPair{}, err
	}
	encrypted, err := EncryptPGPPrivateKey(private.String(), installationSecret)
	if err != nil {
		return PGPKeyPair{}, err
	}
	return PGPKeyPair{Public: public.String(), PrivateEncrypted: encrypted, Fingerprint: strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint)), CreatedAt: now.UTC(), ExpiresAt: expiresAt.UTC()}, nil
}

// ImportPGPKeyPair validates and seals a previously exported private key.
// Identity mismatch is reported to the caller so an admin can explicitly
// confirm an override after seeing the warning.
func ImportPGPKeyPair(armoredPrivate, expectedIdentity string, allowMismatch bool, installationSecret Secret, now time.Time) (PGPKeyPair, bool, error) {
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armoredPrivate))
	if err != nil || len(entities) != 1 {
		return PGPKeyPair{}, false, fmt.Errorf("security: invalid imported OpenPGP private key")
	}
	entity := entities[0]
	identityMatches := false
	for _, identity := range entity.Identities {
		if identity.Name == expectedIdentity {
			identityMatches = true
			break
		}
	}
	if !identityMatches && !allowMismatch {
		return PGPKeyPair{}, false, nil
	}
	if entity.PrivateKey == nil || entity.PrivateKey.Encrypted {
		return PGPKeyPair{}, identityMatches, fmt.Errorf("security: imported OpenPGP private key must be unlocked")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	config := &packet.Config{Time: func() time.Time { return now }}
	signature, err := entity.LatestValidDirectSignature(now, config)
	if err != nil || signature == nil || signature.KeyLifetimeSecs == nil || *signature.KeyLifetimeSecs == 0 {
		if identitySignature, _ := entity.PrimaryIdentity(now, config); identitySignature != nil && identitySignature.KeyLifetimeSecs != nil && *identitySignature.KeyLifetimeSecs > 0 {
			signature = identitySignature
		}
	}
	if err != nil || signature == nil || signature.KeyLifetimeSecs == nil || *signature.KeyLifetimeSecs == 0 {
		for index := range entity.Subkeys {
			binding, bindingErr := entity.Subkeys[index].LatestValidBindingSignature(now, config)
			if bindingErr == nil && binding != nil && binding.KeyLifetimeSecs != nil && *binding.KeyLifetimeSecs > 0 {
				signature = binding
				break
			}
		}
	}
	if signature == nil || signature.KeyLifetimeSecs == nil || *signature.KeyLifetimeSecs == 0 {
		return PGPKeyPair{}, identityMatches, fmt.Errorf("security: imported OpenPGP key has no valid expiry")
	}
	createdAt := entity.PrimaryKey.CreationTime.UTC()
	if signature.CreationTime.Before(createdAt) {
		createdAt = signature.CreationTime.UTC()
	}
	expiresAt := createdAt.Add(time.Duration(*signature.KeyLifetimeSecs) * time.Second).UTC()
	var public, private bytes.Buffer
	publicWriter, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		return PGPKeyPair{}, identityMatches, err
	}
	if err := entity.Serialize(publicWriter); err != nil {
		_ = publicWriter.Close()
		return PGPKeyPair{}, identityMatches, err
	}
	if err := publicWriter.Close(); err != nil {
		return PGPKeyPair{}, identityMatches, err
	}
	privateWriter, err := armor.Encode(&private, openpgp.PrivateKeyType, nil)
	if err != nil {
		return PGPKeyPair{}, identityMatches, err
	}
	if err := entity.SerializePrivate(privateWriter, config); err != nil {
		_ = privateWriter.Close()
		return PGPKeyPair{}, identityMatches, err
	}
	if err := privateWriter.Close(); err != nil {
		return PGPKeyPair{}, identityMatches, err
	}
	encryptedPrivate, err := EncryptPGPPrivateKey(private.String(), installationSecret)
	if err != nil {
		return PGPKeyPair{}, identityMatches, err
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint))
	return PGPKeyPair{Public: public.String(), PrivateEncrypted: encryptedPrivate, Fingerprint: fingerprint, CreatedAt: createdAt, ExpiresAt: expiresAt}, identityMatches, nil
}

// ImportedPGPIdentity returns the primary user identity from one armored
// private key. It does not unlock or persist the key.
func ImportedPGPIdentity(armoredPrivate string, now time.Time) (string, error) {
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armoredPrivate))
	if err != nil || len(entities) != 1 {
		return "", fmt.Errorf("security: invalid imported OpenPGP private key")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, identity := entities[0].PrimaryIdentity(now, &packet.Config{Time: func() time.Time { return now }})
	if identity == nil {
		return "", fmt.Errorf("security: imported OpenPGP private key has no valid identity")
	}
	return identity.Name, nil
}

// EncryptPGPPrivateKey seals an armored OpenPGP private key using
// installation_secret-derived AES-256-GCM key material.
func EncryptPGPPrivateKey(armored string, installationSecret Secret) (string, error) {
	derived, err := installationSecret.Derive(pgpPrivateKeyPurpose, KeyLength)
	if err != nil {
		return "", err
	}
	cipher, err := NewCipher(base64.StdEncoding.EncodeToString(derived), 1)
	if err != nil {
		return "", err
	}
	return cipher.EncryptString(armored)
}

// DecryptPGPPrivateKey opens the encrypted private-key file and parses its
// armored entity. It returns no partially parsed keys on failure.
func DecryptPGPPrivateKey(encrypted string, installationSecret Secret) (string, error) {
	derived, err := installationSecret.Derive(pgpPrivateKeyPurpose, KeyLength)
	if err != nil {
		return "", err
	}
	cipher, err := NewCipher(base64.StdEncoding.EncodeToString(derived), 1)
	if err != nil {
		return "", err
	}
	return cipher.DecryptString(encrypted)
}

// EncryptPGP encrypts plaintext to the first valid recipient public key.
func EncryptPGP(armoredPublic, plaintext string) (string, error) {
	recipients, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armoredPublic))
	if err != nil || len(recipients) == 0 {
		return "", fmt.Errorf("security: invalid OpenPGP recipient key")
	}
	var output bytes.Buffer
	armorWriter, err := armor.Encode(&output, openpgp.MessageType, nil)
	if err != nil {
		return "", err
	}
	messageWriter, err := openpgp.Encrypt(armorWriter, recipients, nil, nil, nil, nil)
	if err != nil {
		_ = armorWriter.Close()
		return "", fmt.Errorf("security: encrypt OpenPGP message: %w", err)
	}
	if _, err := io.WriteString(messageWriter, plaintext); err != nil {
		_ = messageWriter.Close()
		_ = armorWriter.Close()
		return "", err
	}
	if err := messageWriter.Close(); err != nil {
		_ = armorWriter.Close()
		return "", err
	}
	if err := armorWriter.Close(); err != nil {
		return "", err
	}
	return output.String(), nil
}

// ValidatePGPPublicKey accepts one ASCII-armored OpenPGP public key that can
// be used as an encryption recipient.
func ValidatePGPPublicKey(armoredPublic string) error {
	recipients, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armoredPublic))
	if err != nil || len(recipients) == 0 {
		return fmt.Errorf("security: invalid OpenPGP public key")
	}
	for _, recipient := range recipients {
		if recipient.PrivateKey != nil {
			return fmt.Errorf("security: expected a public key")
		}
	}
	return nil
}

// DecryptPGP decrypts an armored message using an already decrypted private
// key entity.
func DecryptPGP(armoredPrivate, armoredMessage string) (string, error) {
	keys, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armoredPrivate))
	if err != nil || len(keys) == 0 {
		return "", fmt.Errorf("security: invalid OpenPGP private key")
	}
	block, err := armor.Decode(strings.NewReader(armoredMessage))
	if err != nil || block.Type != openpgp.MessageType {
		return "", fmt.Errorf("security: invalid armored OpenPGP message")
	}
	message, err := openpgp.ReadMessage(block.Body, keys, nil, nil)
	if err != nil {
		return "", fmt.Errorf("security: decrypt OpenPGP message: %w", err)
	}
	plain, err := io.ReadAll(message.UnverifiedBody)
	if err != nil {
		return "", fmt.Errorf("security: read OpenPGP plaintext: %w", err)
	}
	return string(plain), nil
}
