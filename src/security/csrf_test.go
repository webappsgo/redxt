package security

import (
	"testing"
	"time"
)

func TestCSRFTokenValidWithCurrentAndGraceSecret(t *testing.T) {
	current := newTestSecret(t, SecretCSRF)
	token, err := NewCSRFToken(current)
	if err != nil {
		t.Fatalf("NewCSRFToken: %v", err)
	}
	if !VerifyCSRFToken([]Secret{current}, token, time.Now()) {
		t.Fatal("current secret did not verify its token")
	}
	previous := newTestSecret(t, SecretCSRF)
	previous.ExpiresAt = time.Now().Add(time.Minute)
	previousToken, err := NewCSRFToken(previous)
	if err != nil {
		t.Fatalf("NewCSRFToken(previous): %v", err)
	}
	if !VerifyCSRFToken([]Secret{current, previous}, previousToken, time.Now()) {
		t.Fatal("unexpired previous secret did not verify its token")
	}
	if VerifyCSRFToken([]Secret{current, previous}, previousToken, previous.ExpiresAt) {
		t.Fatal("expired previous secret verified its token")
	}
}

func TestCSRFTokenRejectsMalformedAndWrongSecret(t *testing.T) {
	secret := newTestSecret(t, SecretCSRF)
	other := newTestSecret(t, SecretCSRF)
	token, err := NewCSRFToken(secret)
	if err != nil {
		t.Fatalf("NewCSRFToken: %v", err)
	}
	for _, invalid := range []string{"", "nonce.mac.extra", "short.mac", token[:len(token)-1] + "0"} {
		if VerifyCSRFToken([]Secret{secret}, invalid, time.Now()) {
			t.Errorf("malformed token %q verified", invalid)
		}
	}
	if VerifyCSRFToken([]Secret{other}, token, time.Now()) {
		t.Fatal("different secret verified token")
	}
}
