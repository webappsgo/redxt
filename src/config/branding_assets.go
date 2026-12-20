package config

import (
	"bytes"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// WriteBrandingAsset atomically installs a bounded branding asset in the
// private data assets directory.
func WriteBrandingAsset(dataDir, name string, data []byte) error {
	if strings.TrimSpace(dataDir) == "" || ValidateBrandingAsset(name, data) != nil {
		return fmt.Errorf("config: invalid branding asset")
	}
	directory := filepath.Join(dataDir, "assets")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("config: create branding assets directory: %w", err)
	}
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("config: branding assets path is not a directory")
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("config: secure branding assets directory: %w", err)
	}
	target := filepath.Join(directory, name)
	if info, err := os.Lstat(target); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return fmt.Errorf("config: branding asset target is not a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("config: inspect branding asset target: %w", err)
	}
	return writePrivateAtomic(target, data, ".branding-sync-*.tmp")
}

// ValidateBrandingAsset checks the supported image extension and its content.
func ValidateBrandingAsset(name string, data []byte) error {
	if !validBrandingAssetName(name) || len(data) == 0 || len(data) > 256<<10 {
		return fmt.Errorf("config: invalid branding asset")
	}
	ext := strings.ToLower(filepath.Ext(name))
	detected := http.DetectContentType(data)
	valid := false
	switch ext {
	case ".png":
		valid = strings.HasPrefix(detected, "image/png")
	case ".jpg":
		valid = strings.HasPrefix(detected, "image/jpeg")
	case ".webp":
		valid = strings.HasPrefix(detected, "image/webp")
	case ".ico":
		valid = strings.HasPrefix(detected, "image/vnd.microsoft.icon") || strings.HasPrefix(detected, "image/x-icon")
	case ".svg":
		text := strings.ToLower(string(data))
		valid = strings.Contains(text, "<svg") && !strings.Contains(text, "<script") && !strings.Contains(text, "onload=") && !strings.Contains(text, "javascript:") && !strings.Contains(text, "<foreignobject")
	}
	if !valid {
		return fmt.Errorf("config: branding asset content does not match its file type")
	}
	return nil
}

// RemoveBrandingAsset removes one mirrored asset without following symlinks.
func RemoveBrandingAsset(dataDir, name string) error {
	if strings.TrimSpace(dataDir) == "" || !validBrandingAssetName(name) {
		return fmt.Errorf("config: invalid branding asset")
	}
	directory := filepath.Join(dataDir, "assets")
	dirInfo, err := os.Stat(directory)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !dirInfo.IsDir() {
		return fmt.Errorf("config: branding assets path is not a directory")
	}
	target := filepath.Join(directory, name)
	info, err := os.Lstat(target)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("config: branding asset target is not a regular file")
	}
	if err := os.Remove(target); err != nil {
		return fmt.Errorf("config: remove branding asset: %w", err)
	}
	if runtime.GOOS != "windows" {
		dir, err := os.Open(directory)
		if err != nil {
			return fmt.Errorf("config: open branding assets directory: %w", err)
		}
		defer func() { _ = dir.Close() }()
		if err := dir.Sync(); err != nil {
			return fmt.Errorf("config: sync branding assets directory: %w", err)
		}
	}
	return nil
}

func validBrandingAssetName(name string) bool {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		return false
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".svg", ".png", ".ico", ".webp", ".jpg":
		return true
	default:
		return false
	}
}

func migrateLegacyBrandingAssets(configDir, dataDir string) ([]string, error) {
	if strings.TrimSpace(configDir) == "" || strings.TrimSpace(dataDir) == "" {
		return nil, nil
	}
	oldDir := filepath.Join(configDir, "assets")
	newDir := filepath.Join(dataDir, "assets")
	oldPath, err := filepath.Abs(oldDir)
	if err != nil {
		return nil, fmt.Errorf("config: resolve legacy branding assets: %w", err)
	}
	newPath, err := filepath.Abs(newDir)
	if err != nil {
		return nil, fmt.Errorf("config: resolve branding assets: %w", err)
	}
	if filepath.Clean(oldPath) == filepath.Clean(newPath) {
		return nil, nil
	}
	info, err := os.Lstat(oldDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("config: inspect legacy branding assets: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("config: legacy branding assets path is not a directory")
	}
	entries, err := os.ReadDir(oldDir)
	if err != nil {
		return nil, fmt.Errorf("config: read legacy branding assets: %w", err)
	}
	if len(entries) == 0 {
		if err := os.Remove(oldDir); err != nil {
			return nil, fmt.Errorf("config: remove empty legacy branding assets directory: %w", err)
		}
		return nil, nil
	}
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		return nil, fmt.Errorf("config: create branding assets directory: %w", err)
	}
	newInfo, err := os.Stat(newDir)
	if err != nil || !newInfo.IsDir() {
		return nil, fmt.Errorf("config: branding assets path is not a directory")
	}
	if err := os.Chmod(newDir, 0o700); err != nil {
		return nil, fmt.Errorf("config: secure branding assets directory: %w", err)
	}
	var warnings []string
	for _, entry := range entries {
		name := entry.Name()
		if name == "." || name == ".." || strings.ContainsAny(name, `/\\`) {
			return warnings, fmt.Errorf("config: invalid legacy branding asset name %q", name)
		}
		source := filepath.Join(oldDir, name)
		info, err := os.Lstat(source)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return warnings, fmt.Errorf("config: legacy branding asset %q is not a regular file", name)
		}
		target := filepath.Join(newDir, name)
		if _, err := os.Lstat(target); err == nil {
			warnings = append(warnings, fmt.Sprintf("legacy branding asset %s was kept because a data asset with the same name already exists", name))
			continue
		} else if !os.IsNotExist(err) {
			return warnings, fmt.Errorf("config: inspect branding asset %s: %w", name, err)
		}
		data, err := os.ReadFile(source)
		if err != nil {
			return warnings, fmt.Errorf("config: read legacy branding asset %s: %w", name, err)
		}
		if len(data) > 256<<10 {
			return warnings, fmt.Errorf("config: legacy branding asset %s exceeds 256 KiB", name)
		}
		temp, err := os.CreateTemp(newDir, ".branding-migrate-*")
		if err != nil {
			return warnings, fmt.Errorf("config: stage branding asset %s: %w", name, err)
		}
		staged := temp.Name()
		if err := temp.Chmod(0o600); err != nil {
			_ = temp.Close()
			_ = os.Remove(staged)
			return warnings, fmt.Errorf("config: secure staged branding asset %s: %w", name, err)
		}
		if _, err := temp.Write(data); err != nil {
			_ = temp.Close()
			_ = os.Remove(staged)
			return warnings, fmt.Errorf("config: write staged branding asset %s: %w", name, err)
		}
		if err := temp.Sync(); err != nil {
			_ = temp.Close()
			_ = os.Remove(staged)
			return warnings, fmt.Errorf("config: sync staged branding asset %s: %w", name, err)
		}
		if err := temp.Close(); err != nil {
			_ = os.Remove(staged)
			return warnings, fmt.Errorf("config: close staged branding asset %s: %w", name, err)
		}
		if err := os.Rename(staged, target); err != nil {
			_ = os.Remove(staged)
			return warnings, fmt.Errorf("config: install branding asset %s: %w", name, err)
		}
		copied, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(data, copied) {
			return warnings, fmt.Errorf("config: verify migrated branding asset %s: %w", name, fs.ErrInvalid)
		}
		if err := os.Remove(source); err != nil {
			return warnings, fmt.Errorf("config: remove migrated branding asset %s: %w", name, err)
		}
	}
	if err := os.Remove(oldDir); err != nil && !os.IsNotExist(err) {
		if len(warnings) == 0 {
			warnings = append(warnings, "legacy branding assets directory remains because it is not empty")
		}
	}
	return warnings, nil
}
