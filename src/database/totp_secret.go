package database

import (
	"strconv"
	"strings"
)

// EncodeTOTPSecret adds the database's explicit encryption marker while
// preserving ciphertext already stored in the canonical format.
func EncodeTOTPSecret(value string) string {
	if strings.HasPrefix(value, "enc:") {
		return value
	}
	return "enc:" + value
}

// DecodeTOTPSecret removes the database marker before passing ciphertext to
// the configured encryption cipher.
func DecodeTOTPSecret(value string) string {
	return strings.TrimPrefix(value, "enc:")
}

// TOTPSecretKeyVersion reports the version embedded in a TOTP ciphertext.
func TOTPSecretKeyVersion(value string) int {
	value = DecodeTOTPSecret(value)
	if len(value) < 3 || value[0] != 'v' {
		return 0
	}
	separator := strings.IndexByte(value, ':')
	if separator < 2 {
		return 0
	}
	version, err := strconv.Atoi(value[1:separator])
	if err != nil || version < 1 {
		return 0
	}
	return version
}
