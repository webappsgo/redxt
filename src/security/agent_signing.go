package security

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// SignedAgentInstruction is the Ed25519 JSON envelope used by PART 33.
type SignedAgentInstruction struct {
	KeyID     string `json:"kid"`
	Algorithm string `json:"alg"`
	Payload   string `json:"payload"`
	Signature string `json:"sig"`
}

// ErrInvalidAgentSigningKey reports a malformed encoded Ed25519 private key.
var ErrInvalidAgentSigningKey = errors.New("security: invalid Ed25519 agent signing key")

// GenerateAgentSigningKey returns a base64-encoded Ed25519 private key.
func GenerateAgentSigningKey() (string, error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("security: generate agent signing key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(privateKey), nil
}

// AgentSigningPublicKey derives the public key and its stable key ID.
func AgentSigningPublicKey(encodedPrivateKey string) ([]byte, string, error) {
	privateKey, err := base64.StdEncoding.DecodeString(encodedPrivateKey)
	if err != nil || len(privateKey) != ed25519.PrivateKeySize {
		return nil, "", ErrInvalidAgentSigningKey
	}
	publicKey := ed25519.PrivateKey(privateKey).Public().(ed25519.PublicKey)
	return append([]byte(nil), publicKey...), AgentSigningKeyID(publicKey), nil
}

// AgentSigningKeyID returns the first 16 hexadecimal SHA-256 characters.
func AgentSigningKeyID(publicKey []byte) string {
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:])[:16]
}

// SignAgentInstruction signs the exact payload bytes and builds its envelope.
func SignAgentInstruction(encodedPrivateKey string, payload []byte) (SignedAgentInstruction, error) {
	privateKey, err := base64.StdEncoding.DecodeString(encodedPrivateKey)
	if err != nil || len(privateKey) != ed25519.PrivateKeySize {
		return SignedAgentInstruction{}, ErrInvalidAgentSigningKey
	}
	publicKey := ed25519.PrivateKey(privateKey).Public().(ed25519.PublicKey)
	signature := ed25519.Sign(ed25519.PrivateKey(privateKey), payload)
	return SignedAgentInstruction{
		KeyID: AgentSigningKeyID(publicKey), Algorithm: "ed25519",
		Payload:   base64.RawURLEncoding.EncodeToString(payload),
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	}, nil
}

// VerifyAgentInstruction verifies an envelope against the agent's pinned keys.
func VerifyAgentInstruction(instruction SignedAgentInstruction, trustedKeys map[string]string) ([]byte, error) {
	if instruction.Algorithm != "ed25519" {
		return nil, errors.New("security: unsupported agent instruction algorithm")
	}
	encodedPublicKey, ok := trustedKeys[instruction.KeyID]
	if !ok {
		return nil, errors.New("security: unknown agent instruction signing key")
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(encodedPublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize || AgentSigningKeyID(publicKey) != instruction.KeyID {
		return nil, errors.New("security: invalid trusted agent instruction key")
	}
	payload, err := base64.RawURLEncoding.DecodeString(instruction.Payload)
	if err != nil {
		return nil, errors.New("security: invalid agent instruction payload encoding")
	}
	signature, err := base64.RawURLEncoding.DecodeString(instruction.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(publicKey), payload, signature) {
		return nil, errors.New("security: invalid agent instruction signature")
	}
	return payload, nil
}
