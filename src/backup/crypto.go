package backup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"golang.org/x/crypto/argon2"

	"github.com/webappsgo/redxt/src/security"
)

const (
	saltLength        = 16
	encryptedMagic    = "BKUP1"
	keyIDLength       = 8
	minimumMemoryKiB  = 8 * 1024
	maximumMemoryKiB  = 1024 * 1024
	maximumArgonTime  = 10
	maximumArgonLanes = 64
)

type encryptionHeader struct {
	Salt       []byte
	Params     security.Argon2Params
	Nonce      []byte
	KeyID      string
	BaseBackup string
	AAD        []byte
	PayloadAt  int
}

func encryptArchive(plain []byte, password, baseBackup string) ([]byte, error) {
	if password == "" {
		return nil, ErrPasswordRequired
	}
	if baseBackup != "" && filepath.Base(baseBackup) != baseBackup {
		return nil, fmt.Errorf("backup: invalid incremental base filename")
	}
	if len(baseBackup) > 65535 {
		return nil, fmt.Errorf("backup: incremental base filename is too long")
	}
	params := security.DefaultParams()
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("backup: read random salt: %w", err)
	}
	key := deriveKey(password, salt, params)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("backup: build aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("backup: build gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("backup: read random nonce: %w", err)
	}

	header := make([]byte, 0, 5+saltLength+12+len(nonce)+keyIDLength+2+len(baseBackup))
	header = append(header, encryptedMagic...)
	header = append(header, salt...)
	header = binary.BigEndian.AppendUint32(header, params.Memory)
	header = binary.BigEndian.AppendUint32(header, params.Time)
	header = binary.BigEndian.AppendUint32(header, uint32(params.Threads))
	header = append(header, nonce...)
	header = append(header, passwordKeyID(key)...)
	header = binary.BigEndian.AppendUint16(header, uint16(len(baseBackup)))
	header = append(header, baseBackup...)
	sealed := gcm.Seal(nil, nonce, plain, header)
	return append(header, sealed...), nil
}

func decryptArchive(sealed []byte, password string) ([]byte, error) {
	if password == "" {
		return nil, ErrPasswordRequired
	}
	header, modern, err := parseEncryptionHeader(sealed)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	if !modern {
		return decryptLegacyArchive(sealed, password)
	}
	if len(sealed) < header.PayloadAt {
		return nil, ErrInvalidPassword
	}
	key := deriveKey(password, header.Salt, header.Params)
	if !hmac.Equal([]byte(passwordKeyID(key)), []byte(header.KeyID)) {
		return nil, ErrInvalidPassword
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	plain, err := gcm.Open(nil, header.Nonce, sealed[header.PayloadAt:], header.AAD)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	return plain, nil
}

func decryptLegacyArchive(sealed []byte, password string) ([]byte, error) {
	if len(sealed) < saltLength {
		return nil, ErrInvalidPassword
	}
	salt := sealed[:saltLength]
	gcm, err := gcmFor(password, salt)
	if err != nil {
		return nil, err
	}
	if len(sealed[saltLength:]) < gcm.NonceSize() {
		return nil, ErrInvalidPassword
	}
	nonce := sealed[saltLength : saltLength+gcm.NonceSize()]
	plain, err := gcm.Open(nil, nonce, sealed[saltLength+gcm.NonceSize():], nil)
	if err != nil {
		return nil, ErrInvalidPassword
	}
	return plain, nil
}

func parseEncryptionHeader(sealed []byte) (encryptionHeader, bool, error) {
	if !bytes.HasPrefix(sealed, []byte(encryptedMagic)) {
		return encryptionHeader{}, false, nil
	}
	minimum := len(encryptedMagic) + saltLength + 12 + 12 + keyIDLength + 2
	if len(sealed) < minimum {
		return encryptionHeader{}, true, fmt.Errorf("backup: truncated encryption header")
	}
	offset := len(encryptedMagic)
	header := encryptionHeader{}
	header.Salt = append([]byte(nil), sealed[offset:offset+saltLength]...)
	offset += saltLength
	memory := binary.BigEndian.Uint32(sealed[offset : offset+4])
	offset += 4
	timeCost := binary.BigEndian.Uint32(sealed[offset : offset+4])
	offset += 4
	lanes := binary.BigEndian.Uint32(sealed[offset : offset+4])
	offset += 4
	if memory < minimumMemoryKiB || memory > maximumMemoryKiB || timeCost == 0 || timeCost > maximumArgonTime || lanes == 0 || lanes > maximumArgonLanes {
		return encryptionHeader{}, true, fmt.Errorf("backup: invalid encryption parameters")
	}
	header.Params = security.Argon2Params{Memory: memory, Time: timeCost, Threads: uint8(lanes), KeyLength: security.KeyLength, SaltLength: saltLength}
	header.Nonce = append([]byte(nil), sealed[offset:offset+12]...)
	offset += 12
	header.KeyID = string(sealed[offset : offset+keyIDLength])
	offset += keyIDLength
	baseLength := int(binary.BigEndian.Uint16(sealed[offset : offset+2]))
	offset += 2
	if len(sealed) < offset+baseLength {
		return encryptionHeader{}, true, fmt.Errorf("backup: truncated encryption base name")
	}
	header.BaseBackup = string(sealed[offset : offset+baseLength])
	if header.BaseBackup != "" && filepath.Base(header.BaseBackup) != header.BaseBackup {
		return encryptionHeader{}, true, fmt.Errorf("backup: invalid encryption base name")
	}
	offset += baseLength
	header.AAD = append([]byte(nil), sealed[:offset]...)
	header.PayloadAt = offset
	return header, true, nil
}

func passwordKeyID(key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	return hex.EncodeToString(mac.Sum(nil)[:4])
}

func keyIDMatches(password string, header encryptionHeader) bool {
	if password == "" {
		return false
	}
	got := passwordKeyID(deriveKey(password, header.Salt, header.Params))
	return hmac.Equal([]byte(got), []byte(header.KeyID))
}

func deriveKey(password string, salt []byte, params security.Argon2Params) []byte {
	return argon2.IDKey([]byte(password), salt, params.Time, params.Memory, params.Threads, params.KeyLength)
}

func gcmFor(password string, salt []byte) (cipher.AEAD, error) {
	params := security.DefaultParams()
	block, err := aes.NewCipher(deriveKey(password, salt, params))
	if err != nil {
		return nil, fmt.Errorf("backup: build aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("backup: build gcm: %w", err)
	}
	return gcm, nil
}
