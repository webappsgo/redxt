package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAndRemoveMirroredBrandingAsset(t *testing.T) {
	dataDir := t.TempDir()
	content := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><title>brand</title></svg>`)
	if err := WriteBrandingAsset(dataDir, "brand.svg", content); err != nil {
		t.Fatalf("WriteBrandingAsset: %v", err)
	}
	path := filepath.Join(dataDir, "assets", "brand.svg")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("asset mode=%v err=%v, want 0600", info, err)
	}
	directory, err := os.Stat(filepath.Dir(path))
	if err != nil || directory.Mode().Perm() != 0o700 {
		t.Fatalf("asset directory mode=%v err=%v, want 0700", directory, err)
	}
	if err := RemoveBrandingAsset(dataDir, "brand.svg"); err != nil {
		t.Fatalf("RemoveBrandingAsset: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("asset still exists after removal: %v", err)
	}
}

func TestBrandingAssetSyncRejectsUnsafeNamesAndContent(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "../outside.svg", data: []byte(`<svg/>`)},
		{name: "brand.txt", data: []byte("plain text")},
		{name: "brand.svg", data: []byte(`<svg onload="alert(1)"/>`)},
	} {
		if err := WriteBrandingAsset(t.TempDir(), tc.name, tc.data); err == nil {
			t.Errorf("WriteBrandingAsset(%q) succeeded", tc.name)
		}
	}
}

func TestWriteBrandingAssetUsesSymlinkedAssetsDirectory(t *testing.T) {
	dataDir := t.TempDir()
	target := t.TempDir()
	if err := os.Symlink(target, filepath.Join(dataDir, "assets")); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}
	content := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><title>brand</title></svg>`)
	if err := WriteBrandingAsset(dataDir, "brand.svg", content); err != nil {
		t.Fatalf("WriteBrandingAsset through configured symlink: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(target, "brand.svg"))
	if err != nil || string(got) != string(content) {
		t.Fatalf("symlink target asset=%q err=%v", got, err)
	}
}

func TestBrandingAssetSyncDoesNotReplaceOrRemoveSymlinkedFiles(t *testing.T) {
	dataDir := t.TempDir()
	assets := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assets, 0o700); err != nil {
		t.Fatalf("Mkdir assets: %v", err)
	}
	target := filepath.Join(t.TempDir(), "brand.svg")
	original := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><title>external</title></svg>`)
	if err := os.WriteFile(target, original, 0o600); err != nil {
		t.Fatalf("Write target: %v", err)
	}
	link := filepath.Join(assets, "brand.svg")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("file symlinks are unavailable: %v", err)
	}
	replacement := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><title>replacement</title></svg>`)
	if err := WriteBrandingAsset(dataDir, "brand.svg", replacement); err == nil {
		t.Fatal("WriteBrandingAsset replaced a symlinked asset")
	}
	if err := RemoveBrandingAsset(dataDir, "brand.svg"); err == nil {
		t.Fatal("RemoveBrandingAsset removed a symlinked asset")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != string(original) {
		t.Fatalf("operator target=%q err=%v, want original content", got, err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("asset path no longer points through operator symlink: info=%v err=%v", info, err)
	}
}
