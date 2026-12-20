package security

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
)

func TestAgentSecretEncryptionBindsRecipientAndContext(t *testing.T) {
	privateKey, publicKey, err := GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatalf("GenerateAgentEncryptionKeyPair: %v", err)
	}
	plaintext := []byte("transfer-secret-value")
	envelope, err := EncryptAgentSecret(publicKey, "agent-1/zone-42", plaintext)
	if err != nil {
		t.Fatalf("EncryptAgentSecret: %v", err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	if bytes.Contains(encoded, plaintext) {
		t.Fatal("encrypted envelope contains the plaintext secret")
	}
	decrypted, err := DecryptAgentSecret(privateKey, "agent-1/zone-42", envelope)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("DecryptAgentSecret = %q, %v; want original secret", decrypted, err)
	}
	clear(decrypted)

	if _, err := DecryptAgentSecret(privateKey, "agent-2/zone-42", envelope); !errors.Is(err, ErrInvalidAgentSecretEnvelope) {
		t.Fatalf("wrong context error = %v, want invalid-envelope error", err)
	}
	otherPrivate, _, err := GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatalf("GenerateAgentEncryptionKeyPair for other agent: %v", err)
	}
	if _, err := DecryptAgentSecret(otherPrivate, "agent-1/zone-42", envelope); !errors.Is(err, ErrInvalidAgentSecretEnvelope) {
		t.Fatalf("wrong recipient error = %v, want invalid-envelope error", err)
	}

	ciphertext, err := base64.RawURLEncoding.DecodeString(envelope.Ciphertext)
	if err != nil || len(ciphertext) == 0 {
		t.Fatalf("decode ciphertext for tampering: %v", err)
	}
	ciphertext[0] ^= 1
	envelope.Ciphertext = base64.RawURLEncoding.EncodeToString(ciphertext)
	if _, err := DecryptAgentSecret(privateKey, "agent-1/zone-42", envelope); !errors.Is(err, ErrInvalidAgentSecretEnvelope) {
		t.Fatalf("tampered envelope error = %v, want invalid-envelope error", err)
	}
}

func TestAgentSecretEncryptionRejectsMalformedInput(t *testing.T) {
	if _, err := EncryptAgentSecret(make([]byte, 31), "agent/zone", []byte("secret")); !errors.Is(err, ErrInvalidAgentSecretEnvelope) {
		t.Fatalf("invalid public key error = %v, want invalid-envelope error", err)
	}
	if err := ValidateAgentEncryptionPublicKey(make([]byte, 32)); !errors.Is(err, ErrInvalidAgentSecretEnvelope) {
		t.Fatalf("low-order public key error = %v, want invalid-envelope error", err)
	}
	if _, err := EncryptAgentSecret(make([]byte, 32), "", []byte("secret")); !errors.Is(err, ErrInvalidAgentSecretEnvelope) {
		t.Fatalf("empty context error = %v, want invalid-envelope error", err)
	}
	privateKey, _, err := GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatalf("GenerateAgentEncryptionKeyPair: %v", err)
	}
	if _, err := DecryptAgentSecret(privateKey, "agent/zone", AgentSecretEnvelope{}); !errors.Is(err, ErrInvalidAgentSecretEnvelope) {
		t.Fatalf("empty envelope error = %v, want invalid-envelope error", err)
	}
}
