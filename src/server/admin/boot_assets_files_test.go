package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveBootAssetIsBoundedAndVerifiable(t *testing.T) {
	dataDir := t.TempDir()
	content := "boot image bytes"
	digest := sha256.Sum256([]byte(content))
	key, size, gotDigest, err := saveBootAsset(dataDir, strings.NewReader(content), int64(len(content)), hex.EncodeToString(digest[:]))
	if err != nil {
		t.Fatalf("saveBootAsset: %v", err)
	}
	if size != int64(len(content)) || gotDigest != hex.EncodeToString(digest[:]) {
		t.Fatalf("saveBootAsset metadata = size %d digest %q", size, gotDigest)
	}
	if key == "" || strings.Contains(key, "..") || strings.ContainsRune(key, '\\') {
		t.Fatalf("storage key is not a safe relative key: %q", key)
	}
	stored, err := os.ReadFile(filepath.Join(dataDir, "boot", "assets", filepath.FromSlash(key)))
	if err != nil {
		t.Fatalf("read stored asset: %v", err)
	}
	if string(stored) != content {
		t.Fatalf("stored content = %q, want %q", stored, content)
	}

	if _, _, _, err := saveBootAsset(dataDir, strings.NewReader(content+"!"), int64(len(content)), ""); !errors.Is(err, errBootAssetTooLarge) {
		t.Fatalf("oversized asset error = %v, want errBootAssetTooLarge", err)
	}
	if _, _, _, err := saveBootAsset(dataDir, strings.NewReader(content), int64(len(content)), strings.Repeat("0", 64)); err == nil {
		t.Fatal("saveBootAsset accepted an incorrect expected checksum")
	}
}
