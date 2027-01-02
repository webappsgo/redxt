package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"
)

const csrfMessagePrefix = "csrf-v1|"

// NewCSRFToken creates a signed 32-byte nonce using the stored CSRF secret.
func NewCSRFToken(secret Secret) (string, error) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(nonce)
	return encoded + "." + secret.Sign(csrfMessagePrefix+encoded), nil
}

// VerifyCSRFToken accepts a token signed by the current or unexpired previous secret.
func VerifyCSRFToken(secrets []Secret, token string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(nonce) != 32 || len(parts[1]) != sha256SizeHex {
		return false
	}
	if _, err := hex.DecodeString(parts[1]); err != nil {
		return false
	}
	message := csrfMessagePrefix + parts[0]
	valid := 0
	for _, secret := range secrets {
		if !secret.ExpiresAt.IsZero() && !now.Before(secret.ExpiresAt) {
			continue
		}
		if secret.Verify(message, parts[1]) {
			valid = 1
		}
	}
	return subtle.ConstantTimeEq(int32(valid), 1) == 1
}

const sha256SizeHex = 64
