package avatar

import (
	"crypto/md5"
	"fmt"
	"strings"
)

// GravatarURL returns the remote Gravatar image URL for an account address.
func GravatarURL(email string, size int) string {
	if size < 1 {
		size = 128
	}
	address := strings.ToLower(strings.TrimSpace(email))
	return gravatarURL(address, size)
}

// IdenticonURL uses a non-email identifier for owners that have no email field.
func IdenticonURL(identifier string, size int) string {
	if size < 1 {
		size = 128
	}
	return gravatarURL(strings.TrimSpace(identifier), size)
}

func gravatarURL(identifier string, size int) string {
	hash := md5.Sum([]byte(identifier))
	return fmt.Sprintf("https://www.gravatar.com/avatar/%x?s=%d&d=identicon", hash, size)
}
