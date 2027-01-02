package startup

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/webappsgo/redxt/src/cli"
	"github.com/webappsgo/redxt/src/common/credfile"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/security"
)

func maintenancePGP(ctx context.Context, opts *cli.Options, resolved paths.Paths, streams IO) int {
	args := opts.MaintenanceArgs
	if len(args) < 1 || len(args) > 2 || (args[0] != "export" && args[0] != "import" && args[0] != "delete") || (args[0] != "delete" && len(args) != 2) || (args[0] == "delete" && len(args) != 1) {
		streams.diagnostic("pgp usage: export private | import FILE | delete")
		return ExitUsage
	}
	action := args[0]
	if action == "export" && args[1] != "private" {
		streams.diagnostic("pgp usage: export private")
		return ExitUsage
	}
	if action == "delete" {
		_, _ = fmt.Fprintln(streams.Err, "Warning: deleting this key makes retained and in-flight PGP-encrypted reports undecryptable.")
	}
	phrase := map[string]string{"export": "EXPORT PGP KEY", "import": "IMPORT PGP KEY", "delete": "DELETE PGP KEY"}[action]
	if err := paths.EnsureAll(resolved); err != nil {
		streams.diagnostic("pgp: prepare application directories: %v", err)
		return ExitFailure
	}
	cfg, err := config.Load(resolved)
	if err != nil {
		streams.diagnostic("pgp: load configuration: %v", err)
		return ExitFailure
	}
	if !paths.IsPrivileged() && strings.TrimSpace(cfg.Server.Token) == "" {
		streams.diagnostic("pgp requires root or a configured server.operator_token")
		return ExitFailure
	}
	serverDB, err := database.OpenServer(cfg.Server.Database, resolved.DB)
	if err != nil {
		streams.diagnostic("pgp: open server database: %v", err)
		return ExitFailure
	}
	defer func() { _ = serverDB.Close() }()
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		streams.diagnostic("pgp: initialize server database: %v", err)
		return ExitFailure
	}
	logger, err := logging.New(cfg.Logs, resolved.Logs, logging.Options{Version: "maintenance", Mode: cfg.Server.Mode, ConfigDir: filepath.Dir(resolved.ConfigFile), Loki: cfg.Metrics.Loki, SensitiveValues: cfg.RedactionValues()})
	if err != nil {
		streams.diagnostic("pgp: open audit log: %v", err)
		return ExitFailure
	}
	defer func() { _ = logger.Close() }()
	actor := "cli:server.operator_token"
	if paths.IsPrivileged() {
		actor = fmt.Sprintf("cli:uid:%d", os.Geteuid())
	}
	reason := strings.TrimSpace(opts.Reason)
	succeeded := false
	auditDetails := map[string]any{}
	defer func() { auditSensitiveAttempt(logger, action, actor, reason, succeeded, "", auditDetails) }()
	if err := authorizeSensitiveCLI(opts, resolved, streams, ""); err != nil {
		streams.diagnostic("pgp %s: %v", action, err)
		return ExitFailure
	}
	allowed, err := allowSensitiveAttempt(ctx, serverDB, actor, "pgp", 5, time.Now().UTC())
	if err != nil {
		streams.diagnostic("pgp: check sensitive-operation rate limit: %v", err)
		return ExitFailure
	}
	if !allowed {
		streams.diagnostic("pgp %s rate limit exceeded", action)
		return ExitFailure
	}
	if action == "export" {
		allowed, err = allowSensitiveAttempt(ctx, serverDB, actor, "pgp_export", 1, time.Now().UTC())
		if err != nil {
			streams.diagnostic("pgp: check private-key export rate limit: %v", err)
			return ExitFailure
		}
		if !allowed {
			streams.diagnostic("pgp export rate limit exceeded")
			return ExitFailure
		}
	}
	if utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 {
		streams.diagnostic("pgp requires --reason with 10 to 500 characters")
		return ExitUsage
	}
	if err := confirmSensitiveCLI(opts, streams, phrase); err != nil {
		streams.diagnostic("pgp %s: %v", action, err)
		return ExitFailure
	}
	configDir := resolved.Config
	switch action {
	case "export":
		secret, err := maintenanceInstallationSecret(ctx, serverDB)
		if err != nil {
			streams.diagnostic("pgp export: %v", err)
			return ExitFailure
		}
		encrypted, err := security.ReadPGPPrivateEncrypted(configDir)
		if err != nil {
			streams.diagnostic("pgp export: %v", err)
			return ExitFailure
		}
		private, err := security.DecryptPGPPrivateKey(encrypted, secret)
		if err != nil {
			streams.diagnostic("pgp export: %v", err)
			return ExitFailure
		}
		if _, err := io.WriteString(streams.Out, private); err != nil {
			streams.diagnostic("pgp export: %v", err)
			return ExitFailure
		}
	case "import":
		input, err := os.ReadFile(args[1])
		if err != nil {
			streams.diagnostic("pgp import: read key file: %v", err)
			return ExitFailure
		}
		fqdn, _ := os.Hostname()
		contact := strings.ReplaceAll(strings.TrimSpace(cfg.Server.Contact.Security.Email), "{fqdn}", fqdn)
		expected := cfg.Server.ApplicationName + " Security <" + contact + ">"
		found, identityErr := security.ImportedPGPIdentity(string(input), time.Now().UTC())
		if identityErr != nil {
			streams.diagnostic("pgp import: %v", identityErr)
			return ExitFailure
		}
		auditDetails["identity_override"] = opts.OverrideIdentity
		if found != expected {
			auditDetails["expected_identity"] = expected
			auditDetails["found_identity"] = found
		}
		managed := &Server{Config: cfg, Paths: resolved, ServerDB: serverDB, Log: logger}
		matches, err := managed.importSecurityPGP(ctx, string(input), fqdn, opts.OverrideIdentity)
		if err != nil {
			streams.diagnostic("pgp import: %v", err)
			return ExitFailure
		}
		if !matches && !opts.OverrideIdentity {
			streams.diagnostic("pgp import identity mismatch: expected %q, found %q; use --override-identity to accept the imported identity", expected, found)
			return ExitUsage
		}
	case "delete":
		if _, err := database.ExecContext(ctx, serverDB, database.TimeoutWrite, `UPDATE security_keypair SET revoked = 1 WHERE id = 1`); err != nil {
			streams.diagnostic("pgp delete: update key metadata: %v", err)
			return ExitFailure
		}
		if err := security.DeletePGPKeyPair(configDir); err != nil {
			streams.diagnostic("pgp delete: %v", err)
			return ExitFailure
		}
	}
	succeeded = true
	return ExitOK
}

func maintenanceSecurity(ctx context.Context, opts *cli.Options, resolved paths.Paths, streams IO) int {
	args := opts.MaintenanceArgs
	if len(args) < 2 || len(args) > 4 || args[0] != "export" || (len(args) > 2 && args[2] != "--output") || len(args) == 4 && args[3] == "" {
		streams.diagnostic("security usage: export TRACKING_ID [--output FILE]")
		return ExitUsage
	}
	if !paths.IsPrivileged() && opts.TokenFile == "" && !interactiveOperatorTTY(streams) {
		streams.diagnostic("security export requires root or --token-file - when stdin is not a terminal")
		return ExitFailure
	}
	if err := paths.EnsureAll(resolved); err != nil {
		streams.diagnostic("security export: prepare application directories: %v", err)
		return ExitFailure
	}
	cfg, err := config.Load(resolved)
	if err != nil {
		streams.diagnostic("security export: load configuration: %v", err)
		return ExitFailure
	}
	if err := authorizeSensitiveCLI(opts, resolved, streams, ""); err != nil {
		streams.diagnostic("security export: %v", err)
		return ExitFailure
	}
	db, err := database.OpenServer(cfg.Server.Database, resolved.DB)
	if err != nil {
		streams.diagnostic("security export: open server database: %v", err)
		return ExitFailure
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		streams.diagnostic("security export: initialize server database: %v", err)
		return ExitFailure
	}
	var body string
	var algorithm string
	err = database.QueryRowContext(ctx, db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&body, &algorithm) }, `SELECT body_enc, body_alg FROM security_reports WHERE tracking_id = ?`, args[1])
	if err != nil {
		streams.diagnostic("security export: report unavailable")
		return ExitFailure
	}
	if algorithm != "pgp" && algorithm != "aes-256-gcm" {
		streams.diagnostic("security export: unsupported encrypted report format")
		return ExitFailure
	}
	body = securityReportEncryptedMessage(body, algorithm, cfg.Server.I18n.DefaultLanguage)
	logger, err := logging.New(cfg.Logs, resolved.Logs, logging.Options{Version: "maintenance", Mode: cfg.Server.Mode, ConfigDir: filepath.Dir(resolved.ConfigFile), Loki: cfg.Metrics.Loki, SensitiveValues: cfg.RedactionValues()})
	if err != nil {
		streams.diagnostic("security export: open audit log: %v", err)
		return ExitFailure
	}
	defer func() { _ = logger.Close() }()
	actor := "cli:server.operator_token"
	if paths.IsPrivileged() {
		actor = fmt.Sprintf("cli:uid:%d", os.Geteuid())
	}
	succeeded := false
	defer func() { auditSensitiveAttempt(logger, "security_export", actor, "", succeeded, args[1]) }()
	output := args[1] + ".asc"
	if len(args) == 4 {
		output = args[3]
	}
	if err := writeOutput(output, body, streams); err != nil {
		streams.diagnostic("security export: %v", err)
		return ExitFailure
	}
	succeeded = true
	return ExitOK
}

func authorizeSensitiveCLI(opts *cli.Options, resolved paths.Paths, streams IO, phrase string) error {
	if !paths.IsPrivileged() {
		cfg, err := config.Load(resolved)
		if err != nil || strings.TrimSpace(cfg.Server.Token) == "" {
			return fmt.Errorf("requires root or a configured server.operator_token")
		}
		var token string
		if opts.TokenFile != "" {
			if opts.TokenFile == "-" {
				data, err := io.ReadAll(os.Stdin)
				if err != nil {
					return err
				}
				token = strings.TrimSpace(string(data))
			} else {
				info, err := os.Stat(opts.TokenFile)
				if err != nil {
					return err
				}
				if info.Mode().Perm() != 0600 {
					return fmt.Errorf("token file must have mode 0600")
				}
				if err := credfile.CheckPerms(opts.TokenFile); err != nil {
					return fmt.Errorf("invalid token file: %w", err)
				}
				data, err := os.ReadFile(opts.TokenFile)
				if err != nil {
					return err
				}
				token = strings.TrimSpace(string(data))
			}
		} else if interactiveOperatorTTY(streams) {
			_, _ = fmt.Fprint(streams.Out, "Operator token: ")
			data, err := term.ReadPassword(int(os.Stdin.Fd()))
			_, _ = fmt.Fprintln(streams.Out)
			if err != nil {
				return err
			}
			token = string(data)
		} else {
			return fmt.Errorf("requires --token-file - when stdin is not a terminal")
		}
		if subtle.ConstantTimeCompare([]byte(security.HashToken(token)), []byte(security.HashToken(cfg.Server.Token))) != 1 {
			return fmt.Errorf("server.operator_token authentication failed")
		}
	}
	if phrase != "" {
		return confirmSensitiveCLI(opts, streams, phrase)
	}
	return nil
}

func confirmSensitiveCLI(opts *cli.Options, streams IO, phrase string) error {
	if opts.Confirm != "" {
		if opts.Confirm != phrase {
			return fmt.Errorf("--confirm must exactly match %q", phrase)
		}
		return nil
	}
	if !interactiveOperatorTTY(streams) {
		return fmt.Errorf("requires --confirm %q when not interactive", phrase)
	}
	if !confirmExact(phrase, streams) {
		return fmt.Errorf("typed confirmation did not match")
	}
	return nil
}

func maintenanceInstallationSecret(ctx context.Context, db *database.DB) (security.Secret, error) {
	value, version, _, err := database.GetSecret(ctx, db, security.SecretInstallation)
	if err != nil {
		return security.Secret{}, err
	}
	return security.DecodeSecret(security.SecretInstallation, value, version)
}

func writeOutput(path, value string, streams IO) error {
	if path == "-" {
		_, err := io.WriteString(streams.Out, value)
		return err
	}
	if path == "" {
		return fmt.Errorf("output path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := io.WriteString(file, value); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func auditSensitiveAttempt(logger *logging.Logger, action, actor, reason string, success bool, trackingID string, additional ...map[string]any) bool {
	event := map[string]string{"export": "security.private_key_exported", "import": "security.private_key_imported", "delete": "security.keypair_deleted", "security_export": "security.report_exported"}[action]
	outcome := "success"
	if !success {
		outcome = "failure"
	}
	details := map[string]any{"action": action, "reason": strings.TrimSpace(reason), "ip": "local", "outcome": outcome, "success": success}
	if trackingID != "" {
		details["tracking_id"] = trackingID
	}
	if len(additional) > 0 {
		for key, value := range additional[0] {
			details[key] = value
		}
	}
	result := logging.ResultSuccess
	if !success {
		result = logging.ResultFailure
	}
	return logger.WriteAudit(logging.AuditEntry{Event: event, Category: logging.CategorySecurity, Severity: logging.SeverityInfo, Actor: logging.AuditActor{Type: logging.ActorSystem, ID: actor}, Details: details, Result: result, Source: "local"})
}
