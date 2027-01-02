package config

import (
	"fmt"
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
