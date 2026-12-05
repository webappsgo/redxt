package security

import (
	"errors"
	"testing"
)

func TestUnavailableCipherFailsClosed(t *testing.T) {
	var cipher *Cipher
	if _, err := cipher.EncryptString("secret"); !errors.Is(err, ErrCipherUnavailable) {
		t.Fatalf("EncryptString() error = %v, want ErrCipherUnavailable", err)
	}
	if _, err := cipher.DecryptString("enc:v1:value"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("DecryptString() error = %v, want ErrDecryptFailed", err)
	}
	if got := cipher.Version(); got != 0 {
		t.Fatalf("Version() = %d, want 0", got)
	}
}
