package startup

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

const (
	clusterPGPPublicKey  = "pgp_pub"
	clusterPGPPrivateKey = "pgp_priv_enc"
)

func encryptClusterPGP(cfg *config.Config, public, privateEncrypted string) (map[string]string, error) {
	cipher, err := clusterSecretCipher(cfg)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string, 2)
	for key, value := range map[string]string{
		clusterPGPPublicKey:  public,
		clusterPGPPrivateKey: privateEncrypted,
	} {
		if value == "" {
			return nil, fmt.Errorf("startup: missing cluster PGP value %s", key)
		}
		encrypted, err := cipher.EncryptString(value)
		if err != nil {
			return nil, fmt.Errorf("startup: encrypt cluster PGP value %s: %w", key, err)
		}
		values[key] = "enc:" + encrypted
	}
	return values, nil
}

func decryptClusterPGP(cfg *config.Config, pair database.PGPSecretPair) (string, string, bool, error) {
	if !pair.Found || pair.Public == "" && pair.PrivateEncrypted == "" {
		return "", "", false, nil
	}
	if pair.Public == "" || pair.PrivateEncrypted == "" {
		return "", "", false, fmt.Errorf("startup: incomplete cluster PGP keypair")
	}
	cipher, err := clusterSecretCipher(cfg)
	if err != nil {
		return "", "", false, err
	}
	public, err := decryptClusterSecret(cipher, pair.Public)
	if err != nil {
		return "", "", false, fmt.Errorf("startup: decrypt cluster PGP public key: %w", err)
	}
	privateEncrypted, err := decryptClusterSecret(cipher, pair.PrivateEncrypted)
	if err != nil {
		return "", "", false, fmt.Errorf("startup: decrypt cluster PGP private key: %w", err)
	}
	if _, err := security.PGPFingerprint(public); err != nil {
		return "", "", false, fmt.Errorf("startup: invalid cluster PGP public key: %w", err)
	}
	return public, privateEncrypted, true, nil
}

func clusterSecretCipher(cfg *config.Config) (*security.Cipher, error) {
	if cfg == nil {
		return nil, fmt.Errorf("startup: cluster secret configuration is unavailable")
	}
	return security.NewCipher(cfg.Server.Security.EncryptionKey, cfg.Server.Security.EncryptionKeyVersion)
}

func decryptClusterSecret(cipher *security.Cipher, value string) (string, error) {
	if len(value) < len("enc:v1:") || value[:len("enc:v1:")] != "enc:v1:" {
		return "", fmt.Errorf("invalid encrypted cluster secret")
	}
	return cipher.DecryptString(value[len("enc:"):])
}

func (s *Server) initializeClusterPGP(ctx context.Context) error {
	if s.ServerDB == nil || s.ServerDB.Driver() != database.DriverPostgres {
		return nil
	}
	pair, err := database.ReadPGPSecretPair(ctx, s.ServerDB)
	if err != nil {
		return err
	}
	public, publicErr := security.ReadPGPPublic(s.Paths.Config)
	privateEncrypted, privateErr := security.ReadPGPPrivateEncrypted(s.Paths.Config)
	if publicErr != nil && !os.IsNotExist(publicErr) {
		return publicErr
	}
	if privateErr != nil && !os.IsNotExist(privateErr) {
		return privateErr
	}
	if (publicErr == nil) != (privateErr == nil) {
		return fmt.Errorf("startup: local PGP keypair is incomplete")
	}
	if !pair.Found && publicErr == nil {
		revoked, err := s.clusterPGPRevoked(ctx)
		if err != nil {
			return err
		}
		if revoked {
			if err := security.DeletePGPKeyPair(s.Paths.Config); err != nil {
				return err
			}
		} else {
			values, err := encryptClusterPGP(s.Config, public, privateEncrypted)
			if err != nil {
				return err
			}
			if _, _, err := database.InitializePGPSecretPair(ctx, s.ServerDB, values[clusterPGPPublicKey], values[clusterPGPPrivateKey]); err != nil {
				return fmt.Errorf("startup: initialize cluster PGP secrets: %w", err)
			}
		}
		pair, err = database.ReadPGPSecretPair(ctx, s.ServerDB)
		if err != nil {
			return err
		}
	}
	if err := s.applyClusterPGPSnapshot(ctx, pair); err != nil {
		return err
	}
	s.clusterPGPVersion = int64(pair.Version)
	return nil
}

func applyClusterPGPBootstrap(ctx context.Context, db *database.DB, configDir, public, privateEncrypted string) error {
	if db == nil || public == "" || privateEncrypted == "" {
		return fmt.Errorf("startup: incomplete cluster PGP bootstrap keypair")
	}
	installationSecretValue, version, _, err := database.GetSecret(ctx, db, security.SecretInstallation)
	if err != nil {
		return fmt.Errorf("startup: read installation secret for cluster PGP bootstrap: %w", err)
	}
	installationSecret, err := security.DecodeSecret(security.SecretInstallation, installationSecretValue, version)
	if err != nil {
		return fmt.Errorf("startup: decode installation secret for cluster PGP bootstrap: %w", err)
	}
	private, err := security.DecryptPGPPrivateKey(privateEncrypted, installationSecret)
	if err != nil {
		return fmt.Errorf("startup: decrypt cluster PGP bootstrap private key: %w", err)
	}
	fingerprint, err := security.PGPFingerprint(public)
	if err != nil {
		return fmt.Errorf("startup: validate cluster PGP bootstrap public key: %w", err)
	}
	privateFingerprint, err := security.PGPFingerprint(private)
	if err != nil || privateFingerprint != fingerprint {
		return fmt.Errorf("startup: cluster PGP bootstrap public and private keys do not match")
	}
	if err := security.WritePGPKeyPair(configDir, security.PGPKeyPair{
		Public: public, PrivateEncrypted: privateEncrypted, Fingerprint: fingerprint,
	}); err != nil {
		return fmt.Errorf("startup: install cluster PGP bootstrap keypair: %w", err)
	}
	return nil
}

func (s *Server) syncClusterPGPSecrets(ctx context.Context) error {
	s.securityMu.Lock()
	defer s.securityMu.Unlock()
	s.clusterSecretsMu.Lock()
	defer s.clusterSecretsMu.Unlock()
	pair, err := database.ReadPGPSecretPair(ctx, s.ServerDB)
	if err != nil {
		return err
	}
	if int64(pair.Version) == s.clusterPGPVersion {
		return nil
	}
	if err := s.applyClusterPGPSnapshot(ctx, pair); err != nil {
		return err
	}
	s.clusterPGPVersion = int64(pair.Version)
	return nil
}

func (s *Server) applyClusterPGPSnapshot(ctx context.Context, pair database.PGPSecretPair) error {
	public, privateEncrypted, found, err := decryptClusterPGP(s.Config, pair)
	if err != nil {
		return err
	}
	if !found {
		if !pair.Found {
			return nil
		}
		revoked, err := s.clusterPGPRevoked(ctx)
		if err != nil || !revoked {
			return err
		}
		return security.DeletePGPKeyPair(s.Paths.Config)
	}
	installationSecretValue, version, _, err := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation)
	if err != nil {
		return err
	}
	installationSecret, err := security.DecodeSecret(security.SecretInstallation, installationSecretValue, version)
	if err != nil {
		return err
	}
	privateArmored, err := security.DecryptPGPPrivateKey(privateEncrypted, installationSecret)
	if err != nil {
		previousValue, previousVersion, _, previousErr := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation+"_previous")
		untilValue, _, _, untilErr := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation+"_previous_until")
		if previousErr == nil && untilErr == nil {
			until, parseErr := time.Parse(database.TimeLayout, untilValue)
			if parseErr != nil {
				return fmt.Errorf("startup: parse previous installation secret deadline: %w", parseErr)
			}
			if time.Now().UTC().Before(until) {
				previous, decodeErr := security.DecodeSecret(security.SecretInstallation, previousValue, previousVersion)
				if decodeErr != nil {
					return decodeErr
				}
				privateArmored, err = security.DecryptPGPPrivateKey(privateEncrypted, previous)
				if err == nil {
					privateEncrypted, err = security.EncryptPGPPrivateKey(privateArmored, installationSecret)
				}
			}
		}
	}
	if err != nil {
		return fmt.Errorf("startup: cluster PGP private key does not match the installation secret: %w", err)
	}
	fingerprint, err := security.PGPFingerprint(public)
	if err != nil {
		return err
	}
	privateFingerprint, err := security.PGPFingerprint(privateArmored)
	if err != nil || privateFingerprint != fingerprint {
		return fmt.Errorf("startup: cluster PGP public and private keys do not match")
	}
	return security.WritePGPKeyPair(s.Paths.Config, security.PGPKeyPair{
		Public: public, PrivateEncrypted: privateEncrypted, Fingerprint: fingerprint,
	})
}

func (s *Server) clusterPGPRevoked(ctx context.Context) (bool, error) {
	var revoked int
	err := database.QueryRowContext(ctx, s.ServerDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&revoked)
	}, `SELECT revoked FROM security_keypair WHERE id = 1`)
	if database.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return revoked != 0, nil
}

func (s *Server) publishClusterPGP(ctx context.Context) error {
	if s.ServerDB == nil || s.ServerDB.Driver() != database.DriverPostgres {
		return nil
	}
	s.clusterSecretsMu.Lock()
	defer s.clusterSecretsMu.Unlock()
	public, err := security.ReadPGPPublic(s.Paths.Config)
	if err != nil {
		return err
	}
	privateEncrypted, err := security.ReadPGPPrivateEncrypted(s.Paths.Config)
	if err != nil {
		return err
	}
	values, err := encryptClusterPGP(s.Config, public, privateEncrypted)
	if err != nil {
		return err
	}
	version, err := database.WritePGPSecretPair(ctx, s.ServerDB, values[clusterPGPPublicKey], values[clusterPGPPrivateKey])
	if err != nil {
		return err
	}
	s.clusterPGPVersion = int64(version)
	return nil
}

func (s *Server) deleteClusterPGP(ctx context.Context) error {
	if s.ServerDB == nil || s.ServerDB.Driver() != database.DriverPostgres {
		return nil
	}
	s.clusterSecretsMu.Lock()
	defer s.clusterSecretsMu.Unlock()
	version, err := database.WritePGPSecretPair(ctx, s.ServerDB, "", "")
	if err != nil {
		return err
	}
	s.clusterPGPVersion = int64(version)
	return nil
}
