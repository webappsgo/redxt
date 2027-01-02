package startup

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/redxt/src/cli"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/rotation"
)

func maintenanceSecret(ctx context.Context, opts *cli.Options, resolved paths.Paths, streams IO) int {
	args := opts.MaintenanceArgs
	if len(args) != 2 || args[0] != "rotate" || (args[1] != "installation_secret" && args[1] != "encryption_key") {
		streams.diagnostic("secret usage: rotate {installation_secret|encryption_key}")
		return ExitUsage
	}
	name := args[1]
	reason := strings.TrimSpace(opts.Reason)
	if utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 {
		streams.diagnostic("secret rotate requires --reason with 10 to 500 characters")
		return ExitUsage
	}
	if opts.Confirm != "" && opts.Confirm != name {
		streams.diagnostic("secret rotate confirmation does not match %s", name)
		return ExitUsage
	}
	if opts.Confirm == "" {
		if !interactiveOperatorTTY(streams) {
			streams.diagnostic("secret rotate requires --confirm %s when not interactive", name)
			return ExitUsage
		}
		if !confirmExact(name, streams) {
			streams.diagnostic("secret rotation was not confirmed")
			return ExitFailure
		}
	}
	if err := paths.EnsureAll(resolved); err != nil {
		streams.diagnostic("secret rotate: prepare application directories: %v", err)
		return ExitFailure
	}
	cfg, err := config.Load(resolved)
	if err != nil {
		streams.diagnostic("secret rotate: load configuration: %v", err)
		return ExitFailure
	}
	if !paths.IsPrivileged() && strings.TrimSpace(cfg.Server.Token) == "" {
		streams.diagnostic("secret rotate requires root or a configured server.operator_token")
		return ExitFailure
	}
	if cfg.SecretsUnavailable() {
		streams.diagnostic("secret rotate: secrets file is unavailable")
		return ExitFailure
	}
	serverDB, err := database.OpenServer(cfg.Server.Database, resolved.DB)
	if err != nil {
		streams.diagnostic("secret rotate: open server database: %v", err)
		return ExitFailure
	}
	defer func() { _ = serverDB.Close() }()
	usersDB, err := database.OpenUsers(cfg.Server.Database, resolved.DB)
	if err != nil {
		streams.diagnostic("secret rotate: open users database: %v", err)
		return ExitFailure
	}
	defer func() { _ = usersDB.Close() }()
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		streams.diagnostic("secret rotate: initialize server database: %v", err)
		return ExitFailure
	}
	if err := database.EnsureUsersSchema(ctx, usersDB); err != nil {
		streams.diagnostic("secret rotate: initialize users database: %v", err)
		return ExitFailure
	}
	logger, err := logging.New(cfg.Logs, resolved.Logs, logging.Options{Version: "maintenance", Mode: cfg.Server.Mode, ConfigDir: filepath.Dir(resolved.ConfigFile), Loki: cfg.Metrics.Loki, SensitiveValues: cfg.RedactionValues()})
	if err != nil {
		streams.diagnostic("secret rotate: open audit log: %v", err)
		return ExitFailure
	}
	defer func() { _ = logger.Close() }()
	actor := "cli:server.operator_token"
	if paths.IsPrivileged() {
		actor = "cli:root"
	}
	rotationService := rotation.Service{Config: cfg, ServerDB: serverDB, UsersDB: usersDB, Audit: func(event string, details map[string]any) {
		logger.Audit(logging.AuditEntry{
			Event: event, Category: logging.CategorySecurity, Severity: logging.SeverityInfo,
			Actor:   logging.AuditActor{Type: logging.ActorSystem, ID: actor},
			Details: details, Result: logging.ResultSuccess,
		})
	}}
	request := rotation.Request{Reason: reason, Actor: actor, IP: "local"}
	var result rotation.Result
	if name == "installation_secret" {
		result, err = rotationService.RotateInstallationSecret(ctx, request)
	} else {
		result, err = rotationService.RotateEncryptionKey(ctx, request)
	}
	if err != nil {
		streams.diagnostic("secret rotate: %v", err)
		return ExitFailure
	}
	if name == "installation_secret" {
		_, _ = fmt.Fprintf(streams.Out, "Installation secret rotated to version %d.\n", result.NewVersion)
	} else {
		_, _ = fmt.Fprintf(streams.Out, "Encryption key rotated to version %d; re-encrypted %d server rows and %d user rows.\n", result.NewVersion, result.ServerRows, result.UsersRows)
	}
	return ExitOK
}

func confirmExact(expected string, streams IO) bool {
	_, _ = fmt.Fprintf(streams.Out, "Type %s to confirm: ", expected)
	entered, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false
	}
	return strings.TrimSpace(entered) == expected
}
