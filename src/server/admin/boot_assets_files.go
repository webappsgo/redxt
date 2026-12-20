package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
)

var errBootAssetTooLarge = errors.New("admin: boot asset exceeds its size limit")

// saveBootAsset stores a bounded stream beneath the application data directory
// and returns its opaque storage key, exact byte count, and SHA-256 digest.
func saveBootAsset(dataDir string, source io.Reader, maxBytes int64, expectedSHA256 string) (string, int64, string, error) {
	if dataDir == "" || source == nil || maxBytes <= 0 || maxBytes == math.MaxInt64 {
		return "", 0, "", errors.New("admin: boot asset storage or size limit is unavailable")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", 0, "", fmt.Errorf("admin: create data directory: %w", err)
	}
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return "", 0, "", fmt.Errorf("admin: open data directory: %w", err)
	}
	defer func() { _ = dataRoot.Close() }()
	if err := dataRoot.MkdirAll("boot/assets", 0o700); err != nil {
		return "", 0, "", fmt.Errorf("admin: create boot asset directory: %w", err)
	}
	root, err := dataRoot.OpenRoot("boot/assets")
	if err != nil {
		return "", 0, "", fmt.Errorf("admin: open boot asset directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return "", 0, "", fmt.Errorf("admin: generate boot asset key: %w", err)
	}
	tempName := ".upload-" + hex.EncodeToString(token)
	temp, err := root.OpenFile(tempName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, "", fmt.Errorf("admin: create temporary boot asset: %w", err)
	}
	removeTemp := true
	defer func() {
		_ = temp.Close()
		if removeTemp {
			_ = root.Remove(tempName)
		}
	}()
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(temp, hash), io.LimitReader(source, maxBytes+1))
	if err != nil {
		return "", 0, "", fmt.Errorf("admin: write boot asset: %w", err)
	}
	if written == 0 {
		return "", 0, "", errors.New("admin: boot asset is empty")
	}
	if written > maxBytes {
		return "", 0, "", errBootAssetTooLarge
	}
	if err := temp.Sync(); err != nil {
		return "", 0, "", fmt.Errorf("admin: sync boot asset: %w", err)
	}
	if err := temp.Close(); err != nil {
		return "", 0, "", fmt.Errorf("admin: close boot asset: %w", err)
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if expectedSHA256 != "" {
		expected, decodeErr := hex.DecodeString(strings.TrimSpace(expectedSHA256))
		actual, _ := hex.DecodeString(digest)
		if decodeErr != nil || len(expected) != len(actual) || subtle.ConstantTimeCompare(expected, actual) != 1 {
			return "", 0, "", errors.New("admin: boot asset checksum does not match")
		}
	}
	if err := root.MkdirAll("objects", 0o700); err != nil {
		return "", 0, "", fmt.Errorf("admin: create boot asset object directory: %w", err)
	}
	key := "objects/" + hex.EncodeToString(token)
	if err := root.Rename(tempName, key); err != nil {
		return "", 0, "", fmt.Errorf("admin: publish boot asset: %w", err)
	}
	removeTemp = false
	return key, written, digest, nil
}

// removeBootAssetFile removes one opaque object key without following a path
// outside the boot asset root.
func removeBootAssetFile(dataDir, storageKey string) error {
	if !validBootAssetStorageKey(storageKey) || dataDir == "" {
		return errors.New("admin: invalid boot asset storage key")
	}
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return fmt.Errorf("admin: open data directory: %w", err)
	}
	defer func() { _ = dataRoot.Close() }()
	root, err := dataRoot.OpenRoot("boot/assets")
	if err != nil {
		return fmt.Errorf("admin: open boot asset directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	return root.Remove(storageKey)
}

func openBootAssetFile(dataDir, storageKey string) (*os.File, error) {
	if !validBootAssetStorageKey(storageKey) || dataDir == "" {
		return nil, errors.New("admin: invalid boot asset storage key")
	}
	dataRoot, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, fmt.Errorf("admin: open data directory: %w", err)
	}
	defer func() { _ = dataRoot.Close() }()
	root, err := dataRoot.OpenRoot("boot/assets")
	if err != nil {
		return nil, fmt.Errorf("admin: open boot asset directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(storageKey)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("admin: boot asset is not a regular file")
	}
	return file, nil
}

func validBootAssetStorageKey(key string) bool {
	if !strings.HasPrefix(key, "objects/") || strings.Contains(key, `\`) || key == "objects/" {
		return false
	}
	return len(strings.Split(key, "/")) == 2
}
