package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

const maxAgentSecretBytes = 4096

// ErrInvalidAgentSecretEnvelope identifies malformed or unauthentic encrypted
// agent secret data.
var ErrInvalidAgentSecretEnvelope = errors.New("security: invalid encrypted agent secret")

// AgentSecretEnvelope holds a recipient-bound secret encrypted with X25519
// and AES-GCM for inclusion in a signed agent instruction.
type AgentSecretEnvelope struct {
	EphemeralPublicKey string `json:"ephemeral_public_key" yaml:"ephemeral_public_key"`
	Nonce              string `json:"nonce" yaml:"nonce"`
	Ciphertext         string `json:"ciphertext" yaml:"ciphertext"`
}

// GenerateAgentEncryptionKeyPair creates an X25519 key pair for agent secrets.
func GenerateAgentEncryptionKeyPair() (privateKey, publicKey []byte, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return key.Bytes(), key.PublicKey().Bytes(), nil
}

// AgentEncryptionPublicKey derives the raw X25519 public key from an agent's
// persisted private key.
func AgentEncryptionPublicKey(privateKey []byte) ([]byte, error) {
	private, err := ecdh.X25519().NewPrivateKey(privateKey)
	if err != nil {
		return nil, ErrInvalidAgentSecretEnvelope
	}
	return append([]byte(nil), private.PublicKey().Bytes()...), nil
}

// ValidateAgentEncryptionPublicKey rejects malformed and low-order X25519
// public keys before the server stores them for future instructions.
func ValidateAgentEncryptionPublicKey(publicKey []byte) error {
	if len(publicKey) != 32 {
		return ErrInvalidAgentSecretEnvelope
	}
	peer, err := ecdh.X25519().NewPublicKey(publicKey)
	if err != nil {
		return ErrInvalidAgentSecretEnvelope
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	shared, err := private.ECDH(peer)
	if err != nil {
		return ErrInvalidAgentSecretEnvelope
	}
	clear(shared)
	return nil
}

// EncryptAgentSecret encrypts a bounded secret for one agent and binds it to
// the supplied context so it cannot be moved to another instruction or zone.
func EncryptAgentSecret(publicKey []byte, context string, plaintext []byte) (AgentSecretEnvelope, error) {
	if len(publicKey) != 32 || context == "" || len(context) > 512 || len(plaintext) == 0 || len(plaintext) > maxAgentSecretBytes {
		return AgentSecretEnvelope{}, ErrInvalidAgentSecretEnvelope
	}
	recipient, err := ecdh.X25519().NewPublicKey(publicKey)
	if err != nil {
		return AgentSecretEnvelope{}, ErrInvalidAgentSecretEnvelope
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return AgentSecretEnvelope{}, err
	}
	shared, err := ephemeral.ECDH(recipient)
	if err != nil {
		return AgentSecretEnvelope{}, ErrInvalidAgentSecretEnvelope
	}
	defer clear(shared)
	key, err := deriveAgentSecretKey(shared, context)
	if err != nil {
		return AgentSecretEnvelope{}, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return AgentSecretEnvelope{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return AgentSecretEnvelope{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return AgentSecretEnvelope{}, err
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, []byte(context))
	return AgentSecretEnvelope{
		EphemeralPublicKey: base64.RawURLEncoding.EncodeToString(ephemeral.PublicKey().Bytes()),
		Nonce:              base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext:         base64.RawURLEncoding.EncodeToString(ciphertext),
	}, nil
}

// DecryptAgentSecret opens an agent secret only for the matching private key
// and context. The caller owns and should clear the returned plaintext.
func DecryptAgentSecret(privateKey []byte, context string, envelope AgentSecretEnvelope) ([]byte, error) {
	if len(privateKey) != 32 || context == "" || len(context) > 512 {
		return nil, ErrInvalidAgentSecretEnvelope
	}
	private, err := ecdh.X25519().NewPrivateKey(privateKey)
	if err != nil {
		return nil, ErrInvalidAgentSecretEnvelope
	}
	ephemeralPublic, err := base64.RawURLEncoding.DecodeString(envelope.EphemeralPublicKey)
	if err != nil || len(ephemeralPublic) != 32 {
		return nil, ErrInvalidAgentSecretEnvelope
	}
	peer, err := ecdh.X25519().NewPublicKey(ephemeralPublic)
	if err != nil {
		return nil, ErrInvalidAgentSecretEnvelope
	}
	shared, err := private.ECDH(peer)
	if err != nil {
		return nil, ErrInvalidAgentSecretEnvelope
	}
	defer clear(shared)
	key, err := deriveAgentSecretKey(shared, context)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalidAgentSecretEnvelope
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalidAgentSecretEnvelope
	}
	nonce, err := base64.RawURLEncoding.DecodeString(envelope.Nonce)
	if err != nil || len(nonce) != aead.NonceSize() {
		return nil, ErrInvalidAgentSecretEnvelope
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(envelope.Ciphertext)
	if err != nil || len(ciphertext) < aead.Overhead() || len(ciphertext) > maxAgentSecretBytes+aead.Overhead() {
		return nil, ErrInvalidAgentSecretEnvelope
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(context))
	if err != nil || len(plaintext) == 0 || len(plaintext) > maxAgentSecretBytes {
		clear(plaintext)
		return nil, ErrInvalidAgentSecretEnvelope
	}
	return plaintext, nil
}

func deriveAgentSecretKey(shared []byte, context string) ([]byte, error) {
	reader := hkdf.New(sha256.New, shared, nil, []byte("redxt/agent-secret/v1\x00"+context))
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}
