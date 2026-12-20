package admin

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/urlvars"
	"github.com/webappsgo/redxt/src/user"
)

var ErrSetupStepOrder = errors.New("admin: setup steps are out of order")
var ErrSetupConfigInvalid = errors.New("admin: invalid setup configuration")

type SetupProgress struct {
	Account           string   `json:"account"`
	Token             string   `json:"token"`
	TokenAcknowledged bool     `json:"token_acknowledged"`
	Config            string   `json:"config"`
	Security          string   `json:"security"`
	TwoFactorRequired bool     `json:"two_factor_required"`
	Services          string   `json:"services"`
	Complete          bool     `json:"complete"`
	Pending           []string `json:"pending,omitempty"`
}

func setupStepStatus(done bool) string {
	if done {
		return "done"
	}
	return "pending"
}

func (s *Service) VerifySetupToken(ctx context.Context, token string) (SetupProgress, error) {
	if !s.validSetupToken(ctx, token) {
		return SetupProgress{}, ErrInvalidSetupToken
	}
	return s.SetupProgress(ctx)
}

func (s *Service) validSetupToken(ctx context.Context, token string) bool {
	if strings.TrimSpace(token) == "" {
		return false
	}
	hash, err := security.ReadSetupTokenHash(s.setupTokenPath)
	valid := err == nil && security.VerifyTokenHash(token, hash)
	var complete int
	stateErr := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&complete) },
		`SELECT setup_complete FROM admin_setup_state WHERE id = 1`)
	return valid && stateErr == nil && complete == 0
}

func (s *Service) SetupProgress(ctx context.Context) (SetupProgress, error) {
	var account, acknowledged, configValue, securityValue, twoFactorRequired, servicesValue, complete int
	var tokenHash string
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&account, &tokenHash, &acknowledged, &configValue, &securityValue, &twoFactorRequired, &servicesValue, &complete)
	}, `SELECT account_done, api_token_hash, token_acknowledged, config_done,
		security_done, two_factor_required, services_done, setup_complete FROM admin_setup_state WHERE id = 1`)
	if err != nil {
		return SetupProgress{}, err
	}
	accountDone, tokenDone := account != 0, tokenHash != ""
	configDone, securityDone, servicesDone := configValue != 0, securityValue != 0, servicesValue != 0
	tokenReady := tokenDone && acknowledged != 0
	progress := SetupProgress{Account: setupStepStatus(accountDone), Token: setupStepStatus(tokenReady),
		TokenAcknowledged: acknowledged != 0, Config: setupStepStatus(configDone),
		Security: setupStepStatus(securityDone), TwoFactorRequired: twoFactorRequired != 0,
		Services: setupStepStatus(servicesDone), Complete: complete != 0}
	for _, step := range []struct {
		name string
		done bool
	}{{"account", accountDone}, {"token", tokenDone && progress.TokenAcknowledged},
		{"config", configDone}, {"security", securityDone}, {"services", servicesDone}} {
		if !step.done {
			progress.Pending = append(progress.Pending, step.name)
		}
	}
	return progress, nil
}

func (s *Service) CreateSetupAdmin(ctx context.Context, token, username, email, password string) (Admin, error) {
	if !s.validSetupToken(ctx, token) {
		return Admin{}, ErrInvalidSetupToken
	}
	username, err := user.ValidateAdminName(username)
	if err != nil {
		return Admin{}, ErrConflict
	}
	address, err := user.ValidateEmail(strings.TrimSpace(email))
	if err != nil {
		return Admin{}, err
	}
	if err := (user.PasswordPolicy{MinLength: s.password.MinLength, RequireUppercase: s.password.RequireUppercase,
		RequireLowercase: s.password.RequireLowercase, RequireNumber: s.password.RequireNumber,
		RequireSpecial: s.password.RequireSpecial}).ValidatePassword(password); err != nil {
		return Admin{}, err
	}
	hash, err := security.HashPassword(password)
	if err != nil {
		return Admin{}, err
	}
	var id int64
	err = database.WithTransaction(ctx, s.store.db, func(tx *sql.Tx) error {
		var completed, accountDone int
		if err := tx.QueryRowContext(ctx, `SELECT setup_complete, account_done FROM admin_setup_state WHERE id = 1`).Scan(&completed, &accountDone); err != nil {
			return err
		}
		if completed != 0 || accountDone != 0 {
			return ErrSetupStepOrder
		}
		createdAt := time.Now().UTC()
		result, err := tx.ExecContext(ctx, `INSERT INTO admins
			(username, email, password_hash, disabled, source, created_at, updated_at, password_changed_at)
			VALUES (?, ?, ?, 1, 'setup_pending', ?, ?, ?)`, username, address, hash,
			database.FormatTime(createdAt), database.FormatTime(createdAt), database.FormatTime(createdAt))
		if err != nil {
			if isUniqueViolation(err) {
				return ErrConflict
			}
			return err
		}
		id, err = result.LastInsertId()
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE admin_setup_state SET admin_id = ?, account_done = 1,
			updated_at = CURRENT_TIMESTAMP WHERE id = 1`, id)
		return err
	})
	if err != nil {
		return Admin{}, err
	}
	return s.store.AdminByID(ctx, id)
}

func (s *Service) IssueSetupAPIToken(ctx context.Context, setupToken string) (string, error) {
	return s.issueSetupAPIToken(ctx, setupToken, true)
}

func (s *Service) IssueSetupAPITokenForWeb(ctx context.Context, setupToken string) (string, error) {
	return s.issueSetupAPIToken(ctx, setupToken, false)
}

func (s *Service) issueSetupAPIToken(ctx context.Context, setupToken string, acknowledged bool) (string, error) {
	if !s.validSetupToken(ctx, setupToken) {
		return "", ErrInvalidSetupToken
	}
	secret, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		return "", err
	}
	if err = database.WithTransaction(ctx, s.store.db, func(tx *sql.Tx) error {
		var completed, accountDone int
		if err := tx.QueryRowContext(ctx, `SELECT setup_complete, account_done FROM admin_setup_state WHERE id = 1`).Scan(&completed, &accountDone); err != nil {
			return err
		}
		if completed != 0 || accountDone == 0 {
			return ErrSetupStepOrder
		}
		_, err := tx.ExecContext(ctx, `UPDATE admin_setup_state SET api_token_hash = ?,
			api_token_prefix = ?, api_token_last4 = ?, token_acknowledged = ?,
			updated_at = CURRENT_TIMESTAMP WHERE id = 1`, security.HashToken(secret),
			security.TokenPrefixDisplay(secret), security.TokenLast4(secret), boolInt(acknowledged))
		return err
	}); err != nil {
		return "", err
	}
	return secret, nil
}

func (s *Service) AcknowledgeSetupAPIToken(ctx context.Context, setupToken string) error {
	if !s.validSetupToken(ctx, setupToken) {
		return ErrInvalidSetupToken
	}
	result, err := database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `UPDATE admin_setup_state
		SET token_acknowledged = 1, updated_at = CURRENT_TIMESTAMP
		WHERE id = 1 AND setup_complete = 0 AND account_done = 1 AND api_token_hash <> ''`)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrSetupStepOrder
	}
	return nil
}

func (s *Service) SaveSetupConfig(ctx context.Context, setupToken string, cfg *config.Config, appName, fqdn, mode string,
	forwarders config.DNSForwarderPair) error {
	if !s.validSetupToken(ctx, setupToken) {
		return ErrInvalidSetupToken
	}
	appName = strings.TrimSpace(appName)
	fqdn = strings.TrimSpace(fqdn)
	mode = strings.ToLower(strings.TrimSpace(mode))
	if appName == "" || len(appName) > 120 || (mode != "production" && mode != "development") {
		return ErrSetupConfigInvalid
	}
	if fqdn != "" && !urlvars.IsValidHost(fqdn, mode == "development", paths.ProjectName()) {
		return ErrSetupConfigInvalid
	}
	forwarders, err := config.ValidateDNSForwarderPair(forwarders, cfg.DNS.Forwarders)
	if err != nil {
		return ErrSetupConfigInvalid
	}
	var completed, accountDone, tokenAcknowledged int
	err = database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&completed, &accountDone, &tokenAcknowledged)
	}, `SELECT setup_complete, account_done, token_acknowledged FROM admin_setup_state WHERE id = 1`)
	if err != nil {
		return err
	}
	if completed != 0 || accountDone == 0 || tokenAcknowledged == 0 {
		return ErrSetupStepOrder
	}
	oldName, oldFQDN, oldMode, oldTitle := cfg.Server.ApplicationName, cfg.Server.FQDN, cfg.Server.Mode, cfg.Server.Branding.Title
	oldForwarders := cfg.DNS.Forwarders
	cfg.Server.ApplicationName, cfg.Server.FQDN, cfg.Server.Mode, cfg.Server.Branding.Title = appName, fqdn, mode, appName
	cfg.DNS.Forwarders = forwarders
	if err := cfg.Save(); err != nil {
		cfg.Server.ApplicationName, cfg.Server.FQDN, cfg.Server.Mode, cfg.Server.Branding.Title = oldName, oldFQDN, oldMode, oldTitle
		cfg.DNS.Forwarders = oldForwarders
		return err
	}
	return database.WithTransaction(ctx, s.store.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE admin_setup_state SET config_done = 1,
			updated_at = CURRENT_TIMESTAMP WHERE id = 1 AND setup_complete = 0
			AND account_done = 1 AND token_acknowledged = 1`)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrSetupStepOrder
		}
		return nil
	})
}

func (s *Service) setupAdminID(ctx context.Context, setupToken string, requireTwoFactor bool) (int64, error) {
	if !s.validSetupToken(ctx, setupToken) {
		return 0, ErrInvalidSetupToken
	}
	var id, complete, configDone, twoFactor int
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&id, &complete, &configDone, &twoFactor)
	}, `SELECT admin_id, setup_complete, config_done, two_factor_required FROM admin_setup_state WHERE id = 1`)
	if err != nil {
		return 0, err
	}
	if complete != 0 || configDone == 0 || requireTwoFactor && twoFactor == 0 || id < 1 {
		return 0, ErrSetupStepOrder
	}
	return int64(id), nil
}

func (s *Service) SaveSetupSecurity(ctx context.Context, setupToken string, cfg *config.Config, backupPassword string, twoFactor bool) error {
	if !s.validSetupToken(ctx, setupToken) {
		return ErrInvalidSetupToken
	}
	var configDone, complete, accountID int
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&configDone, &complete, &accountID)
	}, `SELECT config_done, setup_complete, admin_id FROM admin_setup_state WHERE id = 1`)
	if err != nil {
		return err
	}
	if configDone == 0 || complete != 0 || accountID < 1 {
		return ErrSetupStepOrder
	}
	if strings.TrimSpace(backupPassword) != "" {
		previous := cfg.Server.Backup.Encryption
		cfg.Server.Backup.Encryption.Password = backupPassword
		cfg.Server.Backup.Encryption.Enabled = true
		if err := cfg.Save(); err != nil {
			cfg.Server.Backup.Encryption = previous
			return err
		}
	}
	securityDone := !twoFactor
	if twoFactor {
		status, err := s.store.AdminMFAStatus(ctx, int64(accountID))
		if err != nil {
			return err
		}
		securityDone = status.TOTPEnabled
	}
	_, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `UPDATE admin_setup_state SET
		two_factor_required = ?, security_done = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = 1 AND setup_complete = 0 AND config_done = 1`, boolInt(twoFactor), boolInt(securityDone))
	return err
}

func (s *Service) StartSetupAdminTOTP(ctx context.Context, setupToken string) (AdminTOTPSetup, error) {
	adminID, err := s.setupAdminID(ctx, setupToken, true)
	if err != nil {
		return AdminTOTPSetup{}, err
	}
	if pending, pendingErr := s.store.AdminTOTP(ctx, adminID); pendingErr == nil && pending.SetupVerified && !pending.Confirmed {
		if err := s.resetUnacknowledgedSetupTOTP(ctx, adminID); err != nil {
			return AdminTOTPSetup{}, err
		}
	} else if pendingErr != nil && !errors.Is(pendingErr, ErrNotFound) {
		return AdminTOTPSetup{}, pendingErr
	}
	return s.startAdminTOTP(ctx, adminID, "", true)
}

func (s *Service) resetUnacknowledgedSetupTOTP(ctx context.Context, adminID int64) error {
	return database.WithTransaction(ctx, s.store.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type = 'admin'
			AND user_id = ? AND credential_kind = 'totp' AND used_at IS NULL`, adminID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin'
			AND user_id = ? AND state = 'pending_ack'`, adminID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets
			WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`, adminID)
		return err
	})
}

func (s *Service) ConfirmSetupAdminTOTP(ctx context.Context, setupToken, code string) (AdminTOTPRecoveryResult, error) {
	adminID, err := s.setupAdminID(ctx, setupToken, true)
	if err != nil {
		return AdminTOTPRecoveryResult{}, err
	}
	return s.ConfirmAdminTOTP(ctx, adminID, code)
}

func (s *Service) AcknowledgeSetupAdminRecoveryKeys(ctx context.Context, setupToken, acknowledgementID string) error {
	adminID, err := s.setupAdminID(ctx, setupToken, true)
	if err != nil {
		return err
	}
	if err := s.AcknowledgeAdminRecoveryKeys(ctx, adminID, acknowledgementID); err != nil {
		return err
	}
	_, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `UPDATE admin_setup_state SET
		security_done = 1, updated_at = CURRENT_TIMESTAMP WHERE id = 1 AND setup_complete = 0 AND two_factor_required = 1`)
	return err
}

func (s *Service) SaveSetupServices(ctx context.Context, setupToken string, cfg *config.Config, httpsEnabled, multiUserEnabled bool) error {
	if !s.validSetupToken(ctx, setupToken) {
		return ErrInvalidSetupToken
	}
	var securityDone, configDone, complete int
	err := database.QueryRowContext(ctx, s.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&securityDone, &configDone, &complete)
	}, `SELECT security_done, config_done, setup_complete FROM admin_setup_state WHERE id = 1`)
	if err != nil {
		return err
	}
	if securityDone == 0 || configDone == 0 || complete != 0 {
		return ErrSetupStepOrder
	}
	previousSSL, previousUsers := cfg.Server.SSL.Enabled, cfg.Server.Users.Enabled
	cfg.Server.SSL.Enabled, cfg.Server.Users.Enabled = httpsEnabled, multiUserEnabled
	if err := cfg.Save(); err != nil {
		cfg.Server.SSL.Enabled, cfg.Server.Users.Enabled = previousSSL, previousUsers
		return err
	}
	_, err = database.ExecContext(ctx, s.store.db, database.TimeoutWrite, `UPDATE admin_setup_state SET
		services_done = 1, updated_at = CURRENT_TIMESTAMP WHERE id = 1 AND setup_complete = 0 AND security_done = 1`)
	return err
}

func (s *Service) CompleteSetupWizard(ctx context.Context, setupToken string) (Admin, error) {
	if !s.validSetupToken(ctx, setupToken) {
		return Admin{}, ErrInvalidSetupToken
	}
	var admin Admin
	var adminID int64
	var tokenHash, tokenPrefix, tokenLast4 string
	err := database.WithTransaction(ctx, s.store.db, func(tx *sql.Tx) error {
		var complete, accountDone, acknowledged, configDone, securityDone, servicesDone, twoFactor int
		if err := tx.QueryRowContext(ctx, `SELECT setup_complete, admin_id, account_done,
			api_token_hash, api_token_prefix, api_token_last4, token_acknowledged,
			config_done, security_done, services_done, two_factor_required
			FROM admin_setup_state WHERE id = 1`).Scan(&complete, &adminID, &accountDone,
			&tokenHash, &tokenPrefix, &tokenLast4, &acknowledged, &configDone, &securityDone, &servicesDone, &twoFactor); err != nil {
			return err
		}
		if complete != 0 || adminID < 1 || accountDone == 0 || acknowledged == 0 || tokenHash == "" ||
			configDone == 0 || securityDone == 0 || servicesDone == 0 {
			return ErrSetupStepOrder
		}
		if twoFactor != 0 {
			var enabled bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'active')`, adminID).Scan(&enabled); err != nil {
				return err
			}
			if !enabled {
				return ErrSetupStepOrder
			}
		}
		if err := tx.QueryRowContext(ctx, `SELECT id, username, email, password_hash, disabled
			FROM admins WHERE id = ?`, adminID).Scan(&admin.ID, &admin.Username, &admin.Email, &admin.PasswordHash, &admin.Disabled); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE admins SET disabled = 0, source = 'local', updated_at = CURRENT_TIMESTAMP WHERE id = ?`, adminID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tokens
			(owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope)
			VALUES ('admin', ?, 'setup', ?, ?, ?, 'global')`, adminID, tokenHash, tokenPrefix, tokenLast4); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE admin_setup_state SET setup_complete = 1,
			updated_at = CURRENT_TIMESTAMP WHERE id = 1 AND setup_complete = 0`)
		return err
	})
	if err != nil {
		return Admin{}, err
	}
	admin.Disabled = false
	if err := security.RemoveSetupTokenHash(s.setupTokenPath); err != nil {
		return Admin{}, err
	}
	return admin, nil
}
