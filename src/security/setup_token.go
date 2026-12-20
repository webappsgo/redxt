package security

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/webappsgo/redxt/src/paths"
)

const SetupTokenFilename = "setup_token.txt"

// EnsureSetupTokenHash creates a pending setup token only when the hash file
// is absent. It returns plaintext only to the caller that created the file.
func EnsureSetupTokenHash(path string) (string, error) {
	if _, err := os.Lstat(path); err == nil {
		return "", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("security: inspect setup-token hash: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("security: create setup-token directory: %w", err)
	}
	token, err := GenerateSetupToken()
	if err != nil {
		return "", err
	}
	if err := WriteSetupTokenHash(path, HashToken(token)); err != nil {
		return "", err
	}
	return token, nil
}

// WriteSetupTokenHash atomically replaces the owner-only setup-token hash.
func WriteSetupTokenHash(path, hash string) error {
	hash = strings.TrimSpace(hash)
	if len(hash) != 64 {
		return errors.New("security: invalid setup-token hash")
	}
	if _, err := hex.DecodeString(hash); err != nil {
		return errors.New("security: invalid setup-token hash")
	}
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".setup-token-*")
	if err != nil {
		return fmt.Errorf("security: create setup-token temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("security: secure setup-token file: %w", err)
	}
	if err := paths.EnforcePrivateFileACL(temporaryPath); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("security: secure setup-token ACL: %w", err)
	}
	if _, err := temporary.WriteString(hash + "\n"); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("security: write setup-token hash: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("security: sync setup-token hash: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("security: close setup-token hash: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("security: replace setup-token hash: %w", err)
	}
	if runtime.GOOS != "windows" {
		dir, err := os.Open(directory)
		if err != nil {
			return fmt.Errorf("security: open setup-token directory: %w", err)
		}
		defer func() { _ = dir.Close() }()
		if err := dir.Sync(); err != nil {
			return fmt.Errorf("security: sync setup-token directory: %w", err)
		}
	}
	return nil
}

// ReadSetupTokenHash returns the persisted hash without exposing file contents
// to logs or errors.
func ReadSetupTokenHash(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("security: setup-token path is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("security: read setup-token hash: %w", err)
	}
	hash := strings.TrimSpace(string(data))
	if len(hash) != 64 {
		return "", errors.New("security: invalid setup-token hash file")
	}
	if _, err := hex.DecodeString(hash); err != nil {
		return "", errors.New("security: invalid setup-token hash file")
	}
	return hash, nil
}

// RemoveSetupTokenHash removes the pending setup-token hash. A missing file is
// already the completed state and is therefore successful.
func RemoveSetupTokenHash(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("security: remove setup-token hash: %w", err)
	}
	return nil
}
