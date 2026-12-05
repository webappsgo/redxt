package update

// VerifyChecksum exposes the release checksum verifier to companion binaries.
func VerifyChecksum(filePath, expectedHash string) error {
	return verifyChecksum(filePath, expectedHash)
}

// ReplaceBinary atomically replaces a binary with an already verified file.
func ReplaceBinary(currentPath, newBinaryPath string) error {
	return replaceBinary(currentPath, newBinaryPath)
}

// RestartSelf starts the installed binary again with the original arguments.
func RestartSelf() error {
	return restartSelf()
}
