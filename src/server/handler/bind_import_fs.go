package handler

import (
	"bytes"
	"io/fs"
	"path"
	"time"
)

type bindIncludeFS map[string][]byte

func (files bindIncludeFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrInvalid
	}
	data, ok := files[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return &bindIncludeFile{
		Reader: bytes.NewReader(data),
		name:   path.Base(name),
		size:   int64(len(data)),
	}, nil
}

type bindIncludeFile struct {
	*bytes.Reader
	name string
	size int64
}

func (file *bindIncludeFile) Close() error { return nil }

func (file *bindIncludeFile) Stat() (fs.FileInfo, error) {
	return bindIncludeFileInfo{name: file.name, size: file.size}, nil
}

type bindIncludeFileInfo struct {
	name string
	size int64
}

func (info bindIncludeFileInfo) Name() string  { return info.name }
func (info bindIncludeFileInfo) Size() int64   { return info.size }
func (bindIncludeFileInfo) Mode() fs.FileMode  { return 0444 }
func (bindIncludeFileInfo) ModTime() time.Time { return time.Time{} }
func (bindIncludeFileInfo) IsDir() bool        { return false }
func (bindIncludeFileInfo) Sys() any           { return nil }
