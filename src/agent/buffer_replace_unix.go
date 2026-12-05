//go:build !windows

package main

import "os"

func replaceBufferFile(source, destination string) error {
	return os.Rename(source, destination)
}
