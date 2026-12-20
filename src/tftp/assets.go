package tftp

import (
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// AssetRoot confines TFTP reads to a single operator-managed asset directory.
// It exposes no write or directory-enumeration operation.
type AssetRoot struct {
	root *os.Root
}

// OpenAssetRoot opens the directory that contains published boot assets.
func OpenAssetRoot(path string) (*AssetRoot, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("tftp: open asset root: %w", err)
	}
	info, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("tftp: inspect asset root: %w", err)
	}
	if !info.IsDir() {
		_ = root.Close()
		return nil, fmt.Errorf("tftp: asset root is not a directory")
	}
	return &AssetRoot{root: root}, nil
}

// Close releases the directory handle.
func (r *AssetRoot) Close() error {
	if r == nil || r.root == nil {
		return nil
	}
	return r.root.Close()
}

// Open returns one regular asset file. Paths are slash-separated relative
// names; absolute paths, traversal, and directory requests are rejected.
func (r *AssetRoot) Open(name string) (*os.File, error) {
	if r == nil || r.root == nil {
		return nil, fs.ErrClosed
	}
	if name == "" || strings.Contains(name, "\\") || !fs.ValidPath(name) || name == "." {
		return nil, fs.ErrNotExist
	}
	file, err := r.root.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fs.ErrInvalid
	}
	return file, nil
}
