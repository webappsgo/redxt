package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const clusterJoinWireVersion byte = 1

var ErrInvalidClusterJoinCiphertext = errors.New("security: invalid cluster join ciphertext")

// ClusterJoinCipher holds a token-derived key scoped to one cluster and
// joining hostname for the lifetime of a single bootstrap exchange.
type ClusterJoinCipher struct {
	key       [KeyLength]byte
	clusterID string
	hostname  string
}

// NewClusterJoinCipher derives the PART 34 bootstrap-transfer key from the
// one-use join token or the configured cluster API key.
func NewClusterJoinCipher(token, clusterID, hostname string) (*ClusterJoinCipher, error) {
	if token == "" || !clusterJoinContextValue(clusterID) || !clusterJoinContextValue(hostname) {
		return nil, errors.New("security: invalid cluster join encryption context")
	}
	for _, r := range token {
		if r < 0x21 || r > 0x7e {
			return nil, errors.New("security: invalid cluster join credential")
		}
	}
	salt := sha256.Sum256([]byte("cluster_join_" + token))
	key := argon2.IDKey([]byte(token), salt[:16], 3, 64*1024, 4, KeyLength)
	cipher := &ClusterJoinCipher{clusterID: clusterID, hostname: hostname}
	copy(cipher.key[:], key)
	for i := range key {
		key[i] = 0
	}
	return cipher, nil
}

// Encrypt returns RFC 4648 base64 of version || nonce || ciphertext || tag.
func (c *ClusterJoinCipher) Encrypt(field string, plaintext []byte) (string, error) {
	if c == nil || !clusterJoinContextValue(field) {
		return "", errors.New("security: invalid cluster join encryption field")
	}
	aead, err := c.aead()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("security: generate cluster join nonce: %w", err)
	}
	sealed := aead.Seal(nil, nonce, plaintext, c.associatedData(field))
	payload := make([]byte, 1+len(nonce)+len(sealed))
	payload[0] = clusterJoinWireVersion
	copy(payload[1:], nonce)
	copy(payload[1+len(nonce):], sealed)
	return base64.StdEncoding.EncodeToString(payload), nil
}

// Decrypt authenticates the wire version and the field, cluster and hostname.
func (c *ClusterJoinCipher) Decrypt(field, encoded string) ([]byte, error) {
	if c == nil || !clusterJoinContextValue(field) {
		return nil, ErrInvalidClusterJoinCiphertext
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, ErrInvalidClusterJoinCiphertext
	}
	aead, err := c.aead()
	if err != nil {
		return nil, err
	}
	minimum := 1 + aead.NonceSize() + aead.Overhead()
	if len(payload) < minimum || payload[0] != clusterJoinWireVersion {
		return nil, ErrInvalidClusterJoinCiphertext
	}
	nonce := payload[1 : 1+aead.NonceSize()]
	plaintext, err := aead.Open(nil, nonce, payload[1+aead.NonceSize():], c.associatedData(field))
	if err != nil {
		return nil, ErrInvalidClusterJoinCiphertext
	}
	return plaintext, nil
}

// Close clears the derived key from memory after the bootstrap exchange.
func (c *ClusterJoinCipher) Close() {
	if c == nil {
		return
	}
	for i := range c.key {
		c.key[i] = 0
	}
}

func (c *ClusterJoinCipher) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(c.key[:])
	if err != nil {
		return nil, fmt.Errorf("security: initialize cluster join cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("security: initialize cluster join authentication: %w", err)
	}
	return aead, nil
}

func (c *ClusterJoinCipher) associatedData(field string) []byte {
	return []byte("cluster_join_v1|" + c.clusterID + "|" + c.hostname + "|" + field)
}

func clusterJoinContextValue(value string) bool {
	if value == "" || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if r < 0x21 || r > 0x7e || r == '|' {
			return false
		}
	}
	return true
}
