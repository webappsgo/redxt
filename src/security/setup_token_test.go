package security

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetupTokenHashFileLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), SetupTokenFilename)
	token, err := EnsureSetupTokenHash(path)
	if err != nil {
		t.Fatalf("EnsureSetupTokenHash: %v", err)
	}
	if len(token) != SetupTokenLength {
		t.Fatalf("token length = %d, want %d", len(token), SetupTokenLength)
	}
	hash, err := ReadSetupTokenHash(path)
	if err != nil {
		t.Fatalf("ReadSetupTokenHash: %v", err)
	}
	if hash != HashToken(token) {
		t.Fatal("file does not contain the token hash")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %04o, want 0600", info.Mode().Perm())
	}
	if existing, err := EnsureSetupTokenHash(path); err != nil || existing != "" {
		t.Fatalf("second EnsureSetupTokenHash = %q, %v; want empty token", existing, err)
	}
	replacement := HashToken("0123456789abcdef0123456789abcdef")
	if err := WriteSetupTokenHash(path, replacement); err != nil {
		t.Fatalf("WriteSetupTokenHash: %v", err)
	}
	if hash, err = ReadSetupTokenHash(path); err != nil || hash != replacement {
		t.Fatalf("replacement hash = %q, %v", hash, err)
	}
	if err := RemoveSetupTokenHash(path); err != nil {
		t.Fatalf("RemoveSetupTokenHash: %v", err)
	}
	if err := RemoveSetupTokenHash(path); err != nil {
		t.Fatalf("RemoveSetupTokenHash on missing file: %v", err)
	}
}
