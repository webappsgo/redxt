package startup

import (
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

func legacyTOTPEncryptor(cfg *config.Config) func(string) (string, int, error) {
	if cfg == nil {
		return nil
	}
	cipher, err := security.NewCipher(cfg.Server.Security.EncryptionKey, cfg.Server.Security.EncryptionKeyVersion)
	if err != nil {
		return nil
	}
	return func(value string) (string, int, error) {
		encrypted, err := cipher.EncryptString(value)
		return encrypted, cipher.Version(), err
	}
}
