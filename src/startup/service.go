package startup

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	osuser "os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/backup"
	"github.com/webappsgo/redxt/src/cli"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/svcmgr"
)

// adminRecoveryTimeout bounds the two credential-clearing statements and
// the admin count query, which never touch more than one small table.
const adminRecoveryTimeout = 10 * time.Second

// serviceCommand runs the PART 24 `--service` subcommands. Every one of
// them installs, inspects, or drives the init system and then exits
// without starting a server.
func serviceCommand(opts *cli.Options, name string, streams IO) int {
	streams.Program = name
	resolved := paths.ResolveWith(overridesFrom(opts))
	manager := service.New(serviceContext(resolved, name), paths.IsPrivileged(), nil)
	manager.Confirm = func(prompt string) bool {
		return confirm(prompt, streams)
	}

	args := append([]string{opts.Service}, opts.ServiceArgs...)
	if opts.Service == "--install" && !manager.Elevated {
		if tryPrivilegeEscalation("cli.service_escalation_required", os.Args[1:], streams) {
			return ExitOK
		}
	}
	if opts.Service == "--install" && !manager.Elevated {
		_, _ = fmt.Fprintln(streams.Out, i18n.Translate(cliLanguage(), "cli.service_user_fallback"))
	}
	if err := manager.Dispatch(args, streams.Out); err != nil {
		if errors.Is(err, service.ErrNoUserServiceAvailable) {
			_, _ = fmt.Fprintf(streams.Out, "No user service is available on this platform. Start the server with %s --daemon, or ask an administrator to install the system service.\n", name)
			return ExitOK
		}
		_, _ = fmt.Fprintf(streams.Err, "%s: %v\n", name, err)
		if errors.Is(err, service.ErrSystemUserToolsUnavailable) {
			return ExitUnavailable
		}
		if strings.HasPrefix(err.Error(), "service: unknown subcommand") {
			return ExitUsage
		}
		return ExitFailure
	}
	return ExitOK
}

func tryPrivilegeEscalation(messageKey string, args []string, streams IO) bool {
	lookup := service.NewOSPathLookup()
	methods, err := service.DetectEscalationMethods(runtime.GOOS, false, lookup)
	if err != nil || len(methods) == 0 || !confirmEscalation(messageKey, streams) {
		return false
	}
	binaryPath, err := os.Executable()
	if err != nil {
		return false
	}
	return tryServiceEscalation(methods, binaryPath, args, lookup, escalationRunner(streams))
}

func escalationRunner(streams IO) func([]string) error {
	return func(command []string) error {
		if len(command) >= 3 && command[0] == "__redxt_windows_escalation__" {
			return service.RunPlatformEscalation(service.Method(command[1]), command[2], command[3:])
		}
		cmd := exec.Command(command[0], command[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, streams.Out, streams.Err
		return cmd.Run()
	}
}

func cliLanguage() string {
	for _, variable := range []string{"LC_ALL", "LANGUAGE", "LC_MESSAGES", "LANG"} {
		if lang, ok := parseCLILanguage(os.Getenv(variable)); ok {
			return lang
		}
	}
	return i18n.DefaultLanguage
}

func resolveCLILanguage(locale string) string {
	if lang, ok := parseCLILanguage(locale); ok {
		return lang
	}
	return i18n.DefaultLanguage
}

func parseCLILanguage(locale string) (string, bool) {
	for _, candidate := range strings.Split(strings.TrimSpace(locale), ":") {
		candidate = strings.SplitN(candidate, ".", 2)[0]
		candidate = strings.SplitN(candidate, "@", 2)[0]
		candidate = strings.ReplaceAll(candidate, "-", "_")
		language := strings.ToLower(strings.SplitN(candidate, "_", 2)[0])
		if i18n.IsSupported(language) {
			return language, true
		}
	}
	return "", false
}

func confirmEscalation(messageKey string, streams IO) bool {
	_, _ = fmt.Fprintln(streams.Out, i18n.Translate(cliLanguage(), messageKey))
	_, _ = fmt.Fprint(streams.Out, i18n.Translate(cliLanguage(), "cli.escalate_prompt"))
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "s", "si", "sí", "j", "ja", "o", "oui", "نعم", "はい", "是":
		return true
	default:
		return false
	}
}

func tryServiceEscalation(methods []service.Method, binaryPath string, args []string, lookup service.PathLookup, run func([]string) error) bool {
	if len(methods) == 0 {
		return false
	}
	for _, method := range methods {
		command, err := service.EscalationCommand(method, binaryPath, args)
		if err == nil && run(command) == nil {
			return true
		}
	}
	if runtime.GOOS != "windows" {
		if _, err := lookup.LookPath("su"); err == nil {
			command, commandErr := service.EscalationCommand(service.MethodSu, binaryPath, args)
			if commandErr == nil && run(command) == nil {
				return true
			}
		}
	}
	return false
}

// serviceContext fills in the identifiers and resolved directories the
// unit-file templates need. Nothing here is hardcoded: the frozen
// namespace identifiers come from src/paths, which PART 4 makes their
// only home.
func serviceContext(resolved paths.Paths, name string) service.Context {
	return service.Context{
		ProjectName:  name,
		ProjectOrg:   paths.ProjectOrg(),
		InternalOrg:  paths.InternalOrg(),
		InternalName: paths.InternalName(),
		AppName:      config.DefaultApplicationName,
		BinaryPath:   resolved.Binary,
		ConfigDir:    resolved.Config,
		DataDir:      resolved.Data,
		DBDir:        resolved.DB,
		CacheDir:     resolved.Cache,
		LogDir:       resolved.Logs,
		BackupDir:    resolved.Backup,
		PIDFile:      resolved.PIDFile,
	}
}

// confirm asks a yes/no question on the terminal and defaults to no, so
// an unattended run never proceeds through a destructive prompt.
func confirm(prompt string, streams IO) bool {
	_, _ = fmt.Fprintf(streams.Out, "%s [y/N] ", prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	default:
		return false
	}
}

// maintenanceCommand runs the PART 24 `--maintenance` subcommands:
// backup, restore, update, mode, and setup.
func maintenanceCommand(ctx context.Context, opts *cli.Options, name string, streams IO) int {
	streams.Program = name
	resolved := paths.ResolveWith(overridesFrom(opts))

	switch opts.Maintenance {
	case "help", "--help", "-h":
		_, _ = fmt.Fprint(streams.Out, cli.MaintenanceHelp(name, resolved.Backup, opts.Lang))
		return ExitOK
	case "update":
		return maintenanceUpdate(ctx, opts, name, streams)
	case "setup-token":
		return maintenanceSetupToken(ctx, opts, streams)
	case "secret":
		return maintenanceSecret(ctx, opts, resolved, streams)
	case "pgp":
		return maintenancePGP(ctx, opts, resolved, streams)
	case "security":
		return maintenanceSecurity(ctx, opts, resolved, streams)
	case "token":
		return maintenanceToken(resolved, streams)
	case "scheduler":
		return maintenanceScheduler(ctx, opts, resolved, streams)
	case "config":
		if len(opts.MaintenanceArgs) != 1 || opts.MaintenanceArgs[0] != "show" {
			streams.diagnostic("config: expected show")
			return ExitUsage
		}
		ports, err := opts.Ports()
		if err != nil {
			streams.diagnostic("config: %v", err)
			return ExitUsage
		}
		settings := config.PeekStartupSettings(resolved, ports, opts.Address)
		if opts.Mode != "" {
			settings.Mode = opts.Mode
			settings.ModeSource = "command-line flag --mode"
		} else if os.Getenv("MODE") != "" {
			settings.Mode = os.Getenv("MODE")
			settings.ModeSource = "environment variable MODE"
		}
		cfg, err := config.LoadReadOnly(resolved, settings)
		if err != nil {
			streams.diagnostic("config: load configuration: %v", err)
			return ExitFailure
		}
		applyDisplayDirectorySettings(cfg, opts, resolved)
		for _, setting := range cfg.DisplaySettings() {
			if setting.Group == "environment" {
				_, _ = fmt.Fprintf(streams.Out, "environment.%s = %v [%s]\n", setting.Key, setting.Value, setting.Source)
				continue
			}
			_, _ = fmt.Fprintf(streams.Out, "%s = %v [%s]\n", setting.Key, setting.Value, setting.Source)
		}
		return ExitOK
	}

	cfg, err := config.Load(resolved)
	if err != nil {
		streams.diagnostic("maintenance: %v", err)
		return ExitFailure
	}

	switch opts.Maintenance {
	case "backup":
		return maintenanceBackup(ctx, opts, cfg, resolved, streams)
	case "restore":
		return maintenanceRestore(ctx, opts, cfg, resolved, streams)
	case "mode":
		return maintenanceMode(opts, cfg, streams)
	case "setup":
		return maintenanceSetup(ctx, cfg, resolved, streams)
	}

	streams.diagnostic("maintenance: unknown command %q", opts.Maintenance)
	_, _ = fmt.Fprint(streams.Err, cli.MaintenanceHelp(name, resolved.Backup, opts.Lang))
	return ExitUsage
}

func maintenanceScheduler(ctx context.Context, opts *cli.Options, resolved paths.Paths, streams IO) int {
	if len(opts.MaintenanceArgs) < 1 || len(opts.MaintenanceArgs) > 2 {
		streams.diagnostic("scheduler: expected list, show <id>, or history <id>")
		return ExitUsage
	}
	action := opts.MaintenanceArgs[0]
	if action != "list" && (action != "show" && action != "history" || len(opts.MaintenanceArgs) != 2) || action == "list" && len(opts.MaintenanceArgs) != 1 {
		streams.diagnostic("scheduler: expected list, show <id>, or history <id>")
		return ExitUsage
	}
	settings := config.PeekStartupSettings(resolved, nil, "")
	cfg, err := config.LoadReadOnly(resolved, settings)
	if err != nil {
		streams.diagnostic("scheduler: load configuration: %v", err)
		return ExitFailure
	}
	db, err := database.OpenReadOnlyServer(cfg.Server.Database, resolved.DB)
	if err != nil {
		streams.diagnostic("scheduler: open existing database: %v", err)
		return ExitFailure
	}
	defer func() { _ = db.Close() }()
	descriptions := make(map[string]string, len(cfg.Server.Scheduler.Tasks))
	for name, task := range cfg.Server.Scheduler.Tasks {
		descriptions[name] = task.Description
	}
	tasks, err := scheduler.ReadOnlyTasks(ctx, db, descriptions)
	if err != nil {
		streams.diagnostic("scheduler: read tasks: %v", err)
		return ExitFailure
	}
	if action == "list" {
		_, _ = fmt.Fprintln(streams.Out, "NAME\tDESCRIPTION\tSTATUS\tSCHEDULE\tLAST RUN\tNEXT RUN\tENABLED")
		for _, task := range tasks {
			history, historyErr := scheduler.ReadOnlyHistory(ctx, db, task.Name, 1)
			if historyErr != nil {
				streams.diagnostic("scheduler: read history for %s: %v", task.Name, historyErr)
				return ExitFailure
			}
			_, _ = fmt.Fprintf(streams.Out, "%s\t%s\t%s\t%s\t%s\t%s\t%t\n", task.Name, task.Description, taskStatusLabel(task), task.Schedule, formatTaskLastRun(task, history), formatTaskTime(task.NextRunAt), task.Enabled)
		}
		return ExitOK
	}
	taskName := opts.MaintenanceArgs[1]
	var task *scheduler.TaskStatus
	for index := range tasks {
		if tasks[index].Name == taskName {
			task = &tasks[index]
			break
		}
	}
	if task == nil {
		streams.diagnostic("scheduler: task %q not found", taskName)
		return ExitUsage
	}
	history, err := scheduler.ReadOnlyHistory(ctx, db, taskName, 20)
	if err != nil {
		streams.diagnostic("scheduler: read history for %s: %v", taskName, err)
		return ExitFailure
	}
	if action == "show" {
		_, _ = fmt.Fprintf(streams.Out, "Name: %s\nDescription: %s\nStatus: %s\nEnabled: %t\nSchedule: %s\nLast run: %s\nNext run: %s\n", task.Name, task.Description, taskStatusLabel(*task), task.Enabled, task.Schedule, formatTaskLastRun(*task, history), formatTaskTime(task.NextRunAt))
		return ExitOK
	}
	if len(history) == 0 {
		_, _ = fmt.Fprintln(streams.Out, "No execution history.")
		return ExitOK
	}
	_, _ = fmt.Fprintln(streams.Out, "STARTED\tDURATION\tSTATUS\tDETAILS")
	for _, record := range history {
		_, _ = fmt.Fprintf(streams.Out, "%s\t%s\t%s\t%s\n", record.StartedAt.Format(time.RFC3339), record.Duration, record.Status, record.Message)
	}
	return ExitOK
}

func taskStatusLabel(task scheduler.TaskStatus) string {
	if task.Running {
		return "running"
	}
	if strings.TrimSpace(task.LastStatus) == "" {
		return "pending"
	}
	return task.LastStatus
}

func formatTaskTime(value *time.Time) string {
	if value == nil {
		return "—"
	}
	return value.Format(time.RFC3339)
}

func formatTaskLastRun(task scheduler.TaskStatus, history []scheduler.RunRecord) string {
	if task.LastRunAt == nil {
		return "—"
	}
	value := task.LastRunAt.Format(time.RFC3339)
	if len(history) > 0 {
		value += " (" + history[0].Duration.String() + ")"
	}
	return value
}

func applyDisplayDirectorySettings(cfg *config.Config, opts *cli.Options, resolved paths.Paths) {
	set := func(key string, target *string, value, flag, flagValue, variable string) {
		*target = value
		switch {
		case flagValue != "":
			cfg.SetSource(key, "command-line flag "+flag)
		case os.Getenv(variable) != "" && validDisplayDirectory(os.Getenv(variable)):
			cfg.SetSource(key, "environment variable "+variable)
		case cfg.Source(key) == "":
			cfg.SetSource(key, "default")
		}
	}
	set("config.dir", &cfg.ConfigPath.Dir, resolved.Config, "--config", opts.Config, "CONFIG_DIR")
	set("data.dir", &cfg.Data.Dir, resolved.Data, "--data", opts.Data, "DATA_DIR")
	set("cache.dir", &cfg.CachePath.Dir, resolved.Cache, "--cache", opts.Cache, "CACHE_DIR")
	set("log.dir", &cfg.Logs.Dir, resolved.Logs, "--log", opts.Log, "LOG_DIR")
	set("backup.dir", &cfg.BackupPath.Dir, resolved.Backup, "--backup", opts.Backup, "BACKUP_DIR")
}

func validDisplayDirectory(value string) bool {
	_, err := paths.SafeDirPath(value)
	return err == nil
}

func maintenanceToken(resolved paths.Paths, streams IO) int {
	for _, path := range []string{resolved.ConfigFile, filepath.Join(resolved.Config, "secrets.yml")} {
		if _, err := os.Lstat(path); err != nil {
			streams.diagnostic("token: required configuration is unavailable")
			return ExitFailure
		}
	}
	cfg, err := config.Load(resolved)
	if err != nil {
		streams.diagnostic("token: load configuration: %v", err)
		return ExitFailure
	}
	if cfg.SecretsUnavailable() {
		streams.diagnostic("token: secrets file is unavailable")
		return ExitFailure
	}
	masked, err := maskedServerToken(cfg.Server.Token)
	if err != nil {
		streams.diagnostic("token: configured server.token is missing or invalid")
		return ExitFailure
	}
	_, _ = fmt.Fprintln(streams.Out, masked)
	return ExitOK
}

func maskedServerToken(token string) (string, error) {
	info, err := security.ParseToken(token)
	if err != nil || info.OwnerType != security.OwnerAdmin || info.Prefix != security.PrefixAdmin {
		return "", security.ErrInvalidTokenFormat
	}
	return info.Prefix + strings.Repeat("•", 24) + security.TokenLast4(token), nil
}

func maintenanceSetupToken(ctx context.Context, opts *cli.Options, streams IO) int {
	if !paths.IsPrivileged() || !interactiveOperatorTTY(streams) {
		streams.diagnostic("setup-token requires root and an interactive TTY")
		return ExitUsage
	}
	resolved := paths.ResolveWith(overridesFrom(opts))
	cfg, err := config.Load(resolved)
	if err != nil {
		streams.diagnostic("setup-token: %v", err)
		return ExitFailure
	}
	usersDB, err := database.OpenUsers(cfg.Server.Database, resolved.DB)
	if err != nil {
		streams.diagnostic("setup-token: %v", err)
		return ExitFailure
	}
	defer func() { _ = usersDB.Close() }()
	if err := database.EnsureUsersSchema(ctx, usersDB, nil); err != nil {
		streams.diagnostic("setup-token: %v", err)
		return ExitFailure
	}
	complete, err := setupIsComplete(ctx, usersDB)
	if err != nil {
		streams.diagnostic("setup-token: %v", err)
		return ExitFailure
	}
	if complete {
		streams.diagnostic("setup is already complete")
		return ExitUsage
	}
	token, err := security.GenerateSetupToken()
	if err != nil {
		streams.diagnostic("setup-token: %v", err)
		return ExitFailure
	}
	tokenPath := filepath.Join(resolved.Config, security.SetupTokenFilename)
	if err := security.WriteSetupTokenHash(tokenPath, security.HashToken(token)); err != nil {
		streams.diagnostic("setup-token: %v", err)
		return ExitFailure
	}
	if err := setSetupTokenOwner(tokenPath); err != nil {
		streams.diagnostic("setup-token: could not assign the service account as owner of the pending token hash")
		return ExitIOError
	}
	return discloseSetupToken(streams, token)
}

func discloseSetupToken(streams IO, token string) int {
	if _, err := fmt.Fprintf(streams.Out, "Setup token (shown once): %s\n", token); err != nil {
		return failSetupTokenDisclosure(streams)
	}
	return ExitOK
}

func failSetupTokenDisclosure(streams IO) int {
	_, _ = fmt.Fprintln(streams.Err, "Error: the new setup token could not be displayed; run '--maintenance setup-token' again")
	return ExitIOError
}

func setSetupTokenOwner(path string) error {
	if runtime.GOOS == "windows" || !paths.StartedElevated() {
		return nil
	}
	uid, gid, err := setupTokenOwnerIDs(paths.InternalName(), osuser.Lookup)
	if err != nil {
		return err
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return fmt.Errorf("set service account ownership: %w", err)
	}
	return nil
}

func setupTokenOwnerIDs(name string, lookup func(string) (*osuser.User, error)) (int, int, error) {
	identity, err := lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("lookup service account: %w", err)
	}
	uid, err := strconv.Atoi(identity.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse service account uid: %w", err)
	}
	gid, err := strconv.Atoi(identity.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse service account gid: %w", err)
	}
	return uid, gid, nil
}

// maintenanceUpdate forwards `--maintenance update [cmd]` to the same
// implementation `--update [cmd]` uses, which PART 24 documents as two
// spellings of one command rather than two behaviors.
func maintenanceUpdate(ctx context.Context, opts *cli.Options, name string, streams IO) int {
	forwarded := *opts
	forwarded.Update = "check"
	forwarded.UpdateArgs = nil
	if len(opts.MaintenanceArgs) > 0 {
		forwarded.Update = opts.MaintenanceArgs[0]
		forwarded.UpdateArgs = opts.MaintenanceArgs[1:]
	}
	return updateCommand(ctx, &forwarded, name, streams)
}

// maintenanceBackup implements `--maintenance backup [file]
// [--password X]`.
func maintenanceBackup(ctx context.Context, opts *cli.Options, cfg *config.Config, resolved paths.Paths, streams IO) int {
	if len(opts.MaintenanceArgs) > 0 && opts.MaintenanceArgs[0] == "test" {
		return maintenanceBackupTest(ctx, opts.MaintenanceArgs[1:], cfg, resolved, streams)
	}
	filename, password, includeSSL, includeData := splitMaintenanceBackupArgs(opts.MaintenanceArgs)
	if password == "" && (cfg.Server.Backup.Encryption.Enabled || cfg.Server.Backup.Compliance.Enabled) {
		password = promptPassword("Enter backup password: ", streams)
	}

	serverDB, err := database.OpenServer(cfg.Server.Database, resolved.DB)
	if err != nil {
		streams.diagnostic("backup: open server database: %v", err)
		return ExitFailure
	}
	defer func() { _ = serverDB.Close() }()
	if err := database.EnsureServerSchema(ctx, serverDB); err != nil {
		streams.diagnostic("backup: ensure server database schema: %v", err)
		return ExitFailure
	}
	svc := backupService(ctx, cfg, resolved, nil)
	svc.AppSecretsDB = serverDB
	result, err := svc.CreateManual(backup.CreateOptions{
		Filename:    filename,
		Password:    password,
		IncludeSSL:  includeSSL,
		IncludeData: includeData,
		CreatedBy:   currentActor(),
	})
	if err != nil {
		streams.diagnostic("backup: %v", err)
		return ExitFailure
	}
	_, _ = fmt.Fprintf(streams.Out, "Backup created: %s (%d bytes)\n", result.Path, result.SizeBytes)
	return ExitOK
}

func maintenanceBackupTest(ctx context.Context, args []string, cfg *config.Config, resolved paths.Paths, streams IO) int {
	if len(args) > 1 {
		streams.diagnostic("backup test: at most one archive filename is allowed")
		return ExitUsage
	}
	service := backupService(ctx, cfg, resolved, nil)
	filename := ""
	if len(args) == 1 {
		filename = args[0]
	}
	encrypted := strings.HasSuffix(filename, ".enc")
	if filename == "" {
		files, err := service.DefaultTestFilenames()
		if err != nil {
			streams.diagnostic("backup test: %v", err)
			return ExitFailure
		}
		for _, name := range files {
			encrypted = encrypted || strings.HasSuffix(name, ".enc")
		}
	}
	password, ok := maintenanceBackupPassword("", encrypted, streams, "backup test")
	if !ok {
		return ExitFailure
	}
	var results []backup.BackupTestResult
	if filename != "" {
		report, err := service.Test(filename, password)
		results = []backup.BackupTestResult{{Filename: filename, Report: report, Err: err}}
	} else {
		var err error
		results, err = service.TestDefault(password)
		if err != nil {
			streams.diagnostic("backup test: %v", err)
			return ExitFailure
		}
	}
	failed := false
	for _, result := range results {
		if result.Err != nil {
			failed = true
			streams.diagnostic("Backup test failed: %s: %v", result.Filename, result.Err)
			continue
		}
		_, _ = fmt.Fprintf(streams.Out, "Backup test passed: %s\n", result.Filename)
	}
	if failed {
		return ExitFailure
	}
	return ExitOK
}

func maintenanceBackupPassword(password string, encrypted bool, streams IO, command string) (string, bool) {
	if password == "" {
		password = os.Getenv("REDXT_BACKUP_PASSWORD")
	}
	if !encrypted || password != "" {
		return password, true
	}
	if !stdinIsTerminal() {
		streams.diagnostic("%s: an interactive terminal is required to enter the backup password", command)
		return "", false
	}
	return promptPassword("Enter backup password: ", streams), true
}

func scheduledBackupPassword(encrypted bool, streams IO) (string, bool) {
	if !encrypted {
		return "", true
	}
	if password := os.Getenv("REDXT_BACKUP_PASSWORD_NEW"); password != "" {
		return password, true
	}
	if !stdinIsTerminal() {
		streams.diagnostic("restore: an interactive terminal is required to set the scheduled-backup password")
		return "", false
	}
	password := promptPassword("Enter new scheduled-backup password: ", streams)
	confirmation := promptPassword("Confirm new scheduled-backup password: ", streams)
	if password == "" || password != confirmation {
		streams.diagnostic("restore: scheduled-backup password confirmation did not match")
		return "", false
	}
	return password, true
}

func stdinIsTerminal() bool {
	info, err := os.Stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// maintenanceRestore implements `--maintenance restore <file>
// [--password X]`.
func maintenanceRestore(ctx context.Context, opts *cli.Options, cfg *config.Config, resolved paths.Paths, streams IO) int {
	file, password := splitMaintenanceArgs(opts.MaintenanceArgs)
	if password == "" {
		password = os.Getenv("REDXT_BACKUP_PASSWORD")
	}
	if file == "" {
		streams.diagnostic("restore: a backup file is required")
		return ExitUsage
	}
	password, ok := maintenanceBackupPassword(password, strings.HasSuffix(file, ".enc"), streams, "restore")
	if !ok {
		return ExitFailure
	}
	scheduledPassword, ok := scheduledBackupPassword(strings.HasSuffix(file, ".enc"), streams)
	if !ok {
		return ExitFailure
	}

	empty, err := databaseIsEmpty(ctx, cfg, resolved)
	if err != nil {
		streams.diagnostic("restore: %v", err)
		return ExitFailure
	}

	svc := backupService(ctx, cfg, resolved, nil)
	result, err := svc.Restore(backup.RestoreOptions{
		BackupPath:              file,
		Password:                password,
		ScheduledBackupPassword: scheduledPassword,
		Auth: backup.RestoreAuthContext{
			DatabaseEmpty: empty,
			IsRoot:        paths.IsPrivileged(),
		},
		RestoredBy: currentActor(),
	})
	if err != nil {
		streams.diagnostic("restore: %v", err)
		return ExitFailure
	}
	_, _ = fmt.Fprintf(streams.Out, "Restored from %s (created %s)\n", file, result.Manifest.CreatedAt.Format(time.RFC3339))
	if result.OperatorToken != "" {
		_, _ = fmt.Fprintf(streams.Out, "Operator token: %s\n", result.OperatorToken)
	}
	if result.NewServer && result.SetupToken != "" {
		_, _ = fmt.Fprintf(streams.Out, "Primary Admin must be re-created. Setup token: %s\n", result.SetupToken)
	}
	return ExitOK
}

// maintenanceMode implements `--maintenance mode <mode>`. PART 5's
// authorization table allows root outright; anyone else is refused here
// rather than silently rewriting the file.
func maintenanceMode(opts *cli.Options, cfg *config.Config, streams IO) int {
	if len(opts.MaintenanceArgs) == 0 {
		streams.diagnostic("mode: a mode is required (production or development)")
		return ExitUsage
	}
	if !paths.IsPrivileged() {
		streams.diagnostic("mode: changing the application mode requires root")
		return ExitFailure
	}
	if err := config.SetMode(cfg, opts.MaintenanceArgs[0]); err != nil {
		streams.diagnostic("mode: %v", err)
		return ExitUsage
	}
	_, _ = fmt.Fprintf(streams.Out, "Application mode set to %s\n", cfg.Server.Mode)
	return ExitOK
}

// maintenanceSetup implements `--maintenance setup`: it clears the
// Server Admin credentials and prints a one-time setup token that the
// first-run wizard accepts.
func maintenanceSetup(ctx context.Context, cfg *config.Config, resolved paths.Paths, streams IO) int {
	usersDB, err := database.OpenUsers(cfg.Server.Database, resolved.DB)
	if err != nil {
		streams.diagnostic("setup: %v", err)
		return ExitFailure
	}
	defer func() { _ = usersDB.Close() }()

	if err := database.EnsureUsersSchema(ctx, usersDB, legacyTOTPEncryptor(cfg)); err != nil {
		streams.diagnostic("setup: %v", err)
		return ExitFailure
	}

	empty, err := adminsTableEmpty(ctx, usersDB)
	if err != nil {
		streams.diagnostic("setup: %v", err)
		return ExitFailure
	}

	svc := backupService(ctx, cfg, resolved, &adminRecovery{ctx: ctx, db: usersDB})
	token, err := svc.RunSetup(backup.SetupAuthContext{
		DatabaseEmpty: empty,
		IsRoot:        paths.IsPrivileged(),
	}, currentActor())
	if err != nil {
		streams.diagnostic("setup: %v", err)
		return ExitFailure
	}
	_, _ = fmt.Fprintf(streams.Out, "Server Admin credentials cleared. Setup token: %s\n", token)
	return ExitOK
}

// backupService assembles the PART 22 service from the configuration and
// the resolved paths. Audit and Recorder stay nil on the command-line
// path: both are optional, and neither has a server to attach to when
// the binary was invoked purely to make or restore a backup.
func backupService(_ context.Context, cfg *config.Config, resolved paths.Paths, admin backup.AdminRecovery) *backup.Service {
	return &backup.Service{
		Project:        paths.ProjectName(),
		Paths:          resolved,
		Config:         cfg.Server.Backup,
		DatabaseConfig: cfg.Server.Database,
		Retention:      cfg.Server.Backup.Retention,
		Admin:          admin,
		AfterRestore: func(ctx context.Context) error {
			return publishSecurityKey(ctx, resolved.Config, cfg.Web.Security.Keyservers)
		},
	}
}

// adminRecovery is the concrete AdminRecovery the backup package leaves
// to its caller: it clears every Server Admin password hash and revokes
// every admin API token, and touches nothing else.
type adminRecovery struct {
	ctx context.Context
	db  *database.DB
}

// ClearAdminCredentials performs the two statements PART 22's admin
// recovery command specifies.
func (a *adminRecovery) ClearAdminCredentials() error {
	if _, err := database.ExecContext(a.ctx, a.db, adminRecoveryTimeout,
		`UPDATE admins SET password_hash = ''`); err != nil {
		return err
	}
	_, err := database.ExecContext(a.ctx, a.db, adminRecoveryTimeout,
		`DELETE FROM tokens WHERE owner_type = 'admin'`)
	return err
}

// adminsTableEmpty reports whether users.db holds no Server Admin yet,
// which is the "empty database" branch of PART 22's authorization table.
func adminsTableEmpty(ctx context.Context, db *database.DB) (bool, error) {
	count := 0
	err := database.QueryRowContext(ctx, db, adminRecoveryTimeout, func(row *sql.Row) error {
		return row.Scan(&count)
	}, `SELECT COUNT(*) FROM admins`)
	if err != nil {
		return false, err
	}
	return count == 0, nil
}

// databaseIsEmpty reports whether the server has any admin to protect,
// which decides whether a restore may proceed without credentials.
func databaseIsEmpty(ctx context.Context, cfg *config.Config, resolved paths.Paths) (bool, error) {
	usersDB, err := database.OpenUsers(cfg.Server.Database, resolved.DB)
	if err != nil {
		return false, err
	}
	defer func() { _ = usersDB.Close() }()

	if err := database.EnsureUsersSchema(ctx, usersDB, legacyTOTPEncryptor(cfg)); err != nil {
		return false, err
	}
	return adminsTableEmpty(ctx, usersDB)
}

// splitMaintenanceArgs separates the optional positional file argument
// from the `--password X` / `--password=X` form PART 22 documents.
func splitMaintenanceArgs(args []string) (file, password string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--password" || arg == "-password":
			if i+1 < len(args) {
				password = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--password="):
			password = strings.TrimPrefix(arg, "--password=")
		case strings.HasPrefix(arg, "-password="):
			password = strings.TrimPrefix(arg, "-password=")
		case file == "":
			file = arg
		}
	}
	return file, password
}

func splitMaintenanceBackupArgs(args []string) (file, password string, includeSSL, includeData bool) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--include-ssl":
			includeSSL = true
		case "--include-data":
			includeData = true
		case "--password", "-password":
			if i+1 < len(args) {
				password = args[i+1]
				i++
			}
		default:
			if strings.HasPrefix(arg, "--password=") {
				password = strings.TrimPrefix(arg, "--password=")
			} else if strings.HasPrefix(arg, "-password=") {
				password = strings.TrimPrefix(arg, "-password=")
			} else if file == "" && !strings.HasPrefix(arg, "-") {
				file = arg
			}
		}
	}
	return file, password, includeSSL, includeData
}

// promptPassword reads a backup password from the terminal. The value is
// never echoed back, logged, or written anywhere by this function.
func promptPassword(prompt string, streams IO) string {
	_, _ = fmt.Fprint(streams.Out, prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return ""
	}
	return strings.TrimRight(line, "\r\n")
}

// currentActor names the operating-system account that ran the command,
// which is what the backup audit trail records as the actor.
func currentActor() string {
	if name := os.Getenv("USER"); name != "" {
		return name
	}
	if name := os.Getenv("USERNAME"); name != "" {
		return name
	}
	return "cli"
}
