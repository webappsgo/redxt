package tftp

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestAssetRootOpensOnlyRelativeRegularFiles(t *testing.T) {
	rootPath := t.TempDir()
	if err := os.Mkdir(filepath.Join(rootPath, "boot"), 0o700); err != nil {
		t.Fatal(err)
	}
	want := []byte("boot image")
	assetPath := filepath.Join(rootPath, "boot", "loader.efi")
	if err := os.WriteFile(assetPath, want, 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })

	file, err := root.Open("boot/loader.efi")
	if err != nil {
		t.Fatalf("Open(valid asset) error = %v", err)
	}
	data, err := io.ReadAll(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(want) {
		t.Fatalf("asset contents = %q, want %q", data, want)
	}

	for _, name := range []string{"", ".", "../outside", "boot/../outside", `/absolute`, `boot\\loader.efi`} {
		if file, err := root.Open(name); err == nil {
			_ = file.Close()
			t.Errorf("Open(%q) succeeded", name)
		}
	}
	if file, err := root.Open("boot"); err == nil {
		_ = file.Close()
		t.Error("directory request succeeded")
	} else if !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("directory request error = %v, want fs.ErrInvalid", err)
	}
}

func TestAssetRootRejectsSymlinkEscape(t *testing.T) {
	rootPath := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(rootPath, "escape")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	root, err := OpenAssetRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Errorf("close asset root: %v", err)
		}
	}()
	if file, err := root.Open("escape"); err == nil {
		_ = file.Close()
		t.Fatal("asset root followed a symlink outside its directory")
	}
}

func TestAssetRootClosedHandleRejectsReads(t *testing.T) {
	root, err := OpenAssetRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if file, err := root.Open("loader.efi"); file != nil || !errors.Is(err, fs.ErrClosed) {
		t.Fatalf("Open on closed root = (%v, %v), want (nil, fs.ErrClosed)", file, err)
	}
}

func TestOpenAssetRootRejectsRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if root, err := OpenAssetRoot(path); err == nil {
		_ = root.Close()
		t.Fatal("OpenAssetRoot accepted a regular file")
	}
}
