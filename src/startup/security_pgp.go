package startup

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func securityPGPProvider(configDir string, db *database.DB) func(context.Context) (string, string, error) {
	return func(ctx context.Context) (string, string, error) {
		if db == nil {
			return "", "", fmt.Errorf("security report database is unavailable")
		}
		var revoked int
		err := database.QueryRowContext(ctx, db, database.TimeoutSimple, func(row *sql.Row) error {
			return row.Scan(&revoked)
		}, `SELECT revoked FROM security_keypair WHERE id = 1`)
		if database.IsNotFound(err) {
			return "", "", nil
		}
		if err != nil {
			return "", "", err
		}
		if revoked != 0 {
			return "", "", nil
		}
		public, err := security.ReadPGPPublic(configDir)
		if os.IsNotExist(err) {
			return "", "", nil
		}
		if err != nil {
			return "", "", err
		}
		fingerprint, err := security.PGPFingerprint(public)
		if err != nil {
			return "", "", err
		}
		if _, err := security.ReadPGPPrivateEncrypted(configDir); err != nil {
			return "", "", err
		}
		return public, fingerprint, nil
	}
}

func (s *Server) generateSecurityPGP(ctx context.Context, fqdn string) error {
	s.securityMu.Lock()
	defer s.securityMu.Unlock()
	if s.ServerDB == nil {
		return fmt.Errorf("security report database is unavailable")
	}
	configDir := s.Paths.Config
	if _, err := security.ReadPGPPublic(configDir); err == nil {
		return fmt.Errorf("an OpenPGP keypair already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	secretValue, secretVersion, _, err := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation)
	if err != nil {
		return err
	}
	installationSecret, err := security.DecodeSecret(security.SecretInstallation, secretValue, secretVersion)
	if err != nil {
		return err
	}
	contact := strings.ReplaceAll(strings.TrimSpace(s.Config.Server.Contact.Security.Email), "{fqdn}", fqdn)
	if strings.Contains(contact, "{fqdn}") {
		return fmt.Errorf("the request host is required to generate the security identity")
	}
	keypair, err := security.GeneratePGPKeyPair(s.Config.Server.ApplicationName, contact, installationSecret, time.Now().UTC())
	if err != nil {
		return err
	}
	if err := security.WritePGPKeyPair(configDir, keypair); err != nil {
		return err
	}
	if _, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`INSERT INTO security_keypair (id, fingerprint, created_at, expires_at, revoked) VALUES (1, ?, ?, ?, 0) ON CONFLICT(id) DO UPDATE SET fingerprint = excluded.fingerprint, created_at = excluded.created_at, expires_at = excluded.expires_at, last_rotated_at = NULL, revoked = 0`,
		keypair.Fingerprint, database.FormatTime(keypair.CreatedAt), database.FormatTime(keypair.ExpiresAt)); err != nil {
		_ = security.DeletePGPKeyPair(configDir)
		return err
	}
	if err := s.publishClusterPGP(ctx); err != nil {
		return fmt.Errorf("publish cluster PGP keypair: %w", err)
	}
	if err := s.publishSecurityKeyservers(ctx); err != nil {
		s.Log.Security("security.keyserver_publish_failed", slog.String("fingerprint", keypair.Fingerprint), slog.String("error", err.Error()))
	}
	return nil
}

func (s *Server) rotateSecurityPGP(ctx context.Context, fqdn string) error {
	s.securityMu.Lock()
	defer s.securityMu.Unlock()
	if s.ServerDB == nil {
		return fmt.Errorf("security report database is unavailable")
	}
	oldPublic, err := security.ReadPGPPublic(s.Paths.Config)
	if err != nil {
		return err
	}
	if _, err := security.PGPFingerprint(oldPublic); err != nil {
		return err
	}
	secretValue, secretVersion, _, err := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation)
	if err != nil {
		return err
	}
	installationSecret, err := security.DecodeSecret(security.SecretInstallation, secretValue, secretVersion)
	if err != nil {
		return err
	}
	oldPrivateEncrypted, err := security.ReadPGPPrivateEncrypted(s.Paths.Config)
	if err != nil {
		return err
	}
	oldPrivate, err := security.DecryptPGPPrivateKey(oldPrivateEncrypted, installationSecret)
	if err != nil {
		return err
	}
	contact := strings.ReplaceAll(strings.TrimSpace(s.Config.Server.Contact.Security.Email), "{fqdn}", fqdn)
	if strings.Contains(contact, "{fqdn}") {
		return fmt.Errorf("the request host is required to rotate the security identity")
	}
	now := time.Now().UTC()
	pair, err := security.GeneratePGPKeyPair(s.Config.Server.ApplicationName, contact, installationSecret, now)
	if err != nil {
		return err
	}
	pair.Public, err = security.SignPGPPublicKey(pair.Public, oldPrivate, now)
	if err != nil {
		return err
	}
	return s.rotateSecurityPGPWithPair(ctx, pair, oldPrivate, now)
}

func (s *Server) rotateSecurityPGPWithPair(ctx context.Context, pair security.PGPKeyPair, oldPrivate string, now time.Time) error {
	if err := security.WritePGPStagedKeyPair(s.Paths.Config, pair); err != nil {
		return err
	}
	transactionErr := database.WithTransaction(ctx, s.ServerDB, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT tracking_id, body_enc FROM security_reports WHERE body_alg = 'pgp'`)
		if err != nil {
			return err
		}
		type encryptedReport struct{ trackingID, body string }
		reports := make([]encryptedReport, 0)
		for rows.Next() {
			var report encryptedReport
			if err := rows.Scan(&report.trackingID, &report.body); err != nil {
				_ = rows.Close()
				return err
			}
			reports = append(reports, report)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, report := range reports {
			plain, err := security.DecryptPGP(oldPrivate, report.body)
			if err != nil {
				return fmt.Errorf("decrypt retained report %s: %w", report.trackingID, err)
			}
			reencrypted, err := security.EncryptPGP(pair.Public, plain)
			if err != nil {
				return fmt.Errorf("encrypt retained report %s: %w", report.trackingID, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc = ? WHERE tracking_id = ? AND body_alg = 'pgp'`, reencrypted, report.trackingID); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO security_keypair (id, fingerprint, created_at, expires_at, last_rotated_at, revoked) VALUES (1, ?, ?, ?, ?, 0) ON CONFLICT(id) DO UPDATE SET fingerprint = excluded.fingerprint, created_at = excluded.created_at, expires_at = excluded.expires_at, last_rotated_at = excluded.last_rotated_at, revoked = 0`, pair.Fingerprint, database.FormatTime(pair.CreatedAt), database.FormatTime(pair.ExpiresAt), database.FormatTime(now))
		return err
	})
	if transactionErr != nil {
		if cleanupErr := security.RemovePGPStagedKeyPair(s.Paths.Config); cleanupErr != nil {
			return fmt.Errorf("rotation failed: %v; stage cleanup failed: %w", transactionErr, cleanupErr)
		}
		return transactionErr
	}
	if err := security.RecoverPGPStagedKeyPair(s.Paths.Config, pair.Fingerprint); err != nil {
		return err
	}
	if err := s.publishClusterPGP(ctx); err != nil {
		return fmt.Errorf("publish rotated cluster PGP keypair: %w", err)
	}
	if err := s.publishSecurityKeyservers(ctx); err != nil {
		s.Log.Security("security.keyserver_publish_failed", slog.String("fingerprint", pair.Fingerprint), slog.String("error", err.Error()))
	}
	return nil
}

func (s *Server) importSecurityPGP(ctx context.Context, armoredPrivate, fqdn string, allowMismatch bool) (bool, error) {
	s.securityMu.Lock()
	defer s.securityMu.Unlock()
	if s.ServerDB == nil {
		return false, fmt.Errorf("security report database is unavailable")
	}
	secretValue, secretVersion, _, err := database.GetSecret(ctx, s.ServerDB, security.SecretInstallation)
	if err != nil {
		return false, err
	}
	installationSecret, err := security.DecodeSecret(security.SecretInstallation, secretValue, secretVersion)
	if err != nil {
		return false, err
	}
	contact := strings.ReplaceAll(strings.TrimSpace(s.Config.Server.Contact.Security.Email), "{fqdn}", fqdn)
	if strings.Contains(contact, "{fqdn}") {
		return false, fmt.Errorf("the request host is required to import the security identity")
	}
	expectedIdentity := s.Config.Server.ApplicationName + " Security <" + contact + ">"
	pair, identityMatches, err := security.ImportPGPKeyPair(armoredPrivate, expectedIdentity, allowMismatch, installationSecret, time.Now().UTC())
	if err != nil || !identityMatches && !allowMismatch {
		return identityMatches, err
	}
	oldPublic, oldPublicErr := security.ReadPGPPublic(s.Paths.Config)
	if oldPublicErr == nil {
		oldFingerprint, fingerprintErr := security.PGPFingerprint(oldPublic)
		if fingerprintErr != nil {
			return false, fingerprintErr
		}
		if oldFingerprint == pair.Fingerprint {
			return identityMatches, nil
		}
		oldPrivateEncrypted, readErr := security.ReadPGPPrivateEncrypted(s.Paths.Config)
		if readErr != nil {
			return false, readErr
		}
		oldPrivate, decryptErr := security.DecryptPGPPrivateKey(oldPrivateEncrypted, installationSecret)
		if decryptErr != nil {
			return false, decryptErr
		}
		now := time.Now().UTC()
		pair.Public, err = security.SignPGPPublicKey(pair.Public, oldPrivate, now)
		if err != nil {
			return false, err
		}
		if err := s.rotateSecurityPGPWithPair(ctx, pair, oldPrivate, now); err != nil {
			return false, err
		}
		return identityMatches, nil
	} else if !os.IsNotExist(oldPublicErr) {
		return false, oldPublicErr
	}
	var existingFingerprint string
	err = database.QueryRowContext(ctx, s.ServerDB, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&existingFingerprint) }, `SELECT fingerprint FROM security_keypair WHERE id = 1`)
	if err != nil && !database.IsNotFound(err) {
		return false, err
	}
	if !database.IsNotFound(err) && existingFingerprint != pair.Fingerprint {
		var encryptedReports int
		if err := database.QueryRowContext(ctx, s.ServerDB, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&encryptedReports) }, `SELECT COUNT(*) FROM security_reports WHERE body_alg = 'pgp'`); err != nil {
			return false, err
		}
		if encryptedReports > 0 {
			return false, fmt.Errorf("the imported key does not match retained PGP-encrypted reports")
		}
	}
	if err := security.WritePGPKeyPair(s.Paths.Config, pair); err != nil {
		return false, err
	}
	if _, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`INSERT INTO security_keypair (id, fingerprint, created_at, expires_at, last_rotated_at, revoked) VALUES (1, ?, ?, ?, NULL, 0) ON CONFLICT(id) DO UPDATE SET fingerprint = excluded.fingerprint, created_at = excluded.created_at, expires_at = excluded.expires_at, last_rotated_at = NULL, revoked = 0`,
		pair.Fingerprint, database.FormatTime(pair.CreatedAt), database.FormatTime(pair.ExpiresAt)); err != nil {
		_ = security.DeletePGPKeyPair(s.Paths.Config)
		return false, err
	}
	if err := s.publishClusterPGP(ctx); err != nil {
		return false, fmt.Errorf("publish imported cluster PGP keypair: %w", err)
	}
	if err := s.publishSecurityKeyservers(ctx); err != nil {
		s.Log.Security("security.keyserver_publish_failed", slog.String("fingerprint", pair.Fingerprint), slog.String("error", err.Error()))
	}
	return identityMatches, nil
}

func (s *Server) recoverSecurityPGP(ctx context.Context) error {
	var fingerprint string
	var revoked int
	err := database.QueryRowContext(ctx, s.ServerDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&fingerprint, &revoked)
	}, `SELECT fingerprint, revoked FROM security_keypair WHERE id = 1`)
	if err != nil && !database.IsNotFound(err) {
		return err
	}
	if database.IsNotFound(err) {
		fingerprint = ""
	} else if revoked != 0 {
		return security.DeletePGPKeyPair(s.Paths.Config)
	}
	return security.RecoverPGPStagedKeyPair(s.Paths.Config, fingerprint)
}

func (s *Server) retrySecurityKeyservers(ctx context.Context) error {
	return s.publishSecurityKeyservers(ctx)
}

func (s *Server) publishSecurityKeyservers(ctx context.Context) error {
	return publishSecurityKey(ctx, s.Paths.Config, s.Config.Web.Security.Keyservers)
}

func publishSecurityKey(ctx context.Context, configDir string, servers []string) error {
	public, err := security.ReadPGPPublic(configDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	fingerprint, err := security.PGPFingerprint(public)
	if err != nil {
		return err
	}
	return security.PublishSecurityKey(ctx, configDir, fingerprint, public, servers, time.Now().UTC())
}

func (s *Server) deleteSecurityPGP(ctx context.Context) error {
	if s.ServerDB == nil {
		return fmt.Errorf("security report database is unavailable")
	}
	s.securityMu.Lock()
	defer s.securityMu.Unlock()
	result, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`UPDATE security_keypair SET revoked = 1 WHERE id = 1`)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return fmt.Errorf("security keypair metadata is unavailable")
	}
	if err := s.deleteClusterPGP(ctx); err != nil {
		return err
	}
	return security.DeletePGPKeyPair(s.Paths.Config)
}

func securityPGPMetadata(db *database.DB) func(context.Context) (string, time.Time, time.Time, bool, error) {
	return func(ctx context.Context) (string, time.Time, time.Time, bool, error) {
		var fingerprint string
		var createdRaw, expiresRaw any
		var revoked int
		err := database.QueryRowContext(ctx, db, database.TimeoutSimple, func(row *sql.Row) error {
			return row.Scan(&fingerprint, &createdRaw, &expiresRaw, &revoked)
		}, `SELECT fingerprint, created_at, expires_at, revoked FROM security_keypair WHERE id = 1`)
		if err != nil {
			if database.IsNotFound(err) {
				return "", time.Time{}, time.Time{}, false, nil
			}
			return "", time.Time{}, time.Time{}, false, err
		}
		return fingerprint, database.ScanTime(createdRaw), database.ScanTime(expiresRaw), revoked == 0, nil
	}
}
