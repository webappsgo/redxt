package startup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/webappsgo/redxt/src/cli"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/pidfile"
	svcmgr "github.com/webappsgo/redxt/src/svcmgr"
	"github.com/webappsgo/redxt/src/update"
)

// checkForUpdate is the scheduler handler for PART 19's update_check
// task. It honors server.update.defer_days, so the scheduled check only
// sees a release once it has aged past the operator's soak window. Automatic
// installation stages the verified binary and requests a supervised restart
// only when this process started elevated on Unix.
func (s *Server) checkForUpdate(ctx context.Context) error {
	cfg := s.Config.Server.Update
	client := update.NewClient()
	release, err := client.CheckEligible(ctx, version.Version(), cfg.Branch, cfg.DeferDays, time.Now())
	if err != nil {
		return err
	}
	if err := saveUpdateCheckState(ctx, s.Paths, s.Config.Server.Database, cfg.Branch, version.Version(), release, time.Now().UTC()); err != nil {
		return fmt.Errorf("record successful update check: %w", err)
	}
	if release == nil {
		return nil
	}
	s.Log.Infof("Update available: %s (branch %s)", release.TagName, cfg.Branch)
	if !cfg.AutoInstall {
		return nil
	}
	if runtime.GOOS == "windows" || !paths.StartedElevated() {
		s.Log.Audit(logging.AuditEntry{
			Event: "update.install_skipped", Category: logging.CategoryServer,
			Severity: logging.SeverityInfo,
			Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "update_check"},
			Details:  map[string]any{"version": release.TagName, "reason": "not_elevated"},
			Result:   logging.ResultSuccess,
		})
		return nil
	}
	if err := client.StageUpdate(ctx, release, s.Paths.Data, s.Paths.Binary); err != nil {
		return err
	}
	s.Log.Audit(logging.AuditEntry{
		Event: "update.staged", Category: logging.CategoryServer,
		Severity: logging.SeverityInfo,
		Actor:    logging.AuditActor{Type: logging.ActorSystem, ID: "update_check"},
		Details:  map[string]any{"version": release.TagName},
		Result:   logging.ResultSuccess,
	})
	manager := serviceManagerDetector()
	if !serviceRestartsOnFailure(manager) {
		s.Log.Infof("Update %s is staged; restart the server to apply it", release.TagName)
		return nil
	}
	select {
	case s.restartRequested <- struct{}{}:
		return nil
	default:
		return fmt.Errorf("update: restart is already pending")
	}
}

func serviceRestartsOnFailure(manager string) bool {
	switch manager {
	case "systemd", "launchd", "runit", "s6", "rcd":
		return true
	default:
		return false
	}
}

func saveUpdateCheckState(ctx context.Context, resolved paths.Paths, dbConfig config.Database, branch, currentVersion string, release *update.Release, checkedAt time.Time) error {
	db, err := database.OpenServer(dbConfig, resolved.DB)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		return err
	}
	latestVersion := currentVersion
	available := release != nil
	if release != nil {
		latestVersion = release.TagName
	}
	return database.SaveUpdateCheckState(ctx, db, database.UpdateCheckState{
		Branch: branch, CurrentVersion: currentVersion, LatestVersion: latestVersion,
		Available: available, CheckedAt: checkedAt,
	})
}

func loadUpdateCheckState(ctx context.Context, resolved paths.Paths, dbConfig config.Database) (*database.UpdateCheckState, string, error) {
	if dbConfig.Type == "" || dbConfig.Type == database.DriverSQLite {
		if _, err := os.Stat(filepath.Join(resolved.DB, database.ServerDBFile)); err != nil {
			if os.IsNotExist(err) {
				return nil, "", nil
			}
			return nil, "", err
		}
	}
	db, err := database.OpenServer(dbConfig, resolved.DB)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = db.Close() }()
	state, err := database.LoadUpdateCheckState(ctx, db)
	if err != nil {
		return nil, "", err
	}
	taskStatus, err := database.LoadLatestTaskStatus(ctx, db, "update_check")
	if err != nil {
		return state, "", err
	}
	return state, taskStatus, nil
}

func printUpdateCheckStatus(ctx context.Context, streams IO, resolved paths.Paths, dbConfig config.Database) {
	state, taskStatus, err := loadUpdateCheckState(ctx, resolved, dbConfig)
	if err != nil {
		_, _ = fmt.Fprintln(streams.Out, "Update check: unknown")
		return
	}
	if taskStatus == "failed" {
		if state == nil {
			streams.diagnostic("Warning: update check task failed; no successful result is available")
		} else {
			streams.diagnostic("Warning: update check task failed; showing last successful result")
		}
	}
	if state == nil {
		_, _ = fmt.Fprintln(streams.Out, "Update check: unknown")
		return
	}
	age := time.Since(state.CheckedAt)
	if age < 0 || age > 48*time.Hour || state.CurrentVersion != version.Version() {
		_, _ = fmt.Fprintf(streams.Out, "Update check: unknown (last successful check at %s UTC)\n", state.CheckedAt.UTC().Format(time.RFC3339))
		return
	}
	result := "current"
	if state.Available {
		result = "available: " + state.LatestVersion
	}
	_, _ = fmt.Fprintf(streams.Out, "Update check: %s (checked %s UTC)\n", result, state.CheckedAt.UTC().Format(time.RFC3339))
}

// updateCommand runs the PART 8 --update subcommands, which print and
// exit without starting a server.
func updateCommand(ctx context.Context, opts *cli.Options, name string, streams IO) int {
	streams.Program = name
	resolved := paths.ResolveWith(overridesFrom(opts))
	if updateRequiresServiceUser(opts) && paths.StartedElevated() && runtime.GOOS != "windows" {
		identity, err := ensureServiceIdentity(resolved)
		if err == nil {
			err = paths.EnsureAll(resolved)
		}
		if err == nil && resolved.PIDFile != "" && !pidfile.IsContainer() {
			err = paths.EnsurePIDFile(resolved.PIDFile, paths.DirMode())
		}
		if err == nil {
			err = paths.RepairAllPermissions(resolved, paths.PermissionRepairOptions{})
		}
		if err == nil {
			err = chownStartupPaths(resolved, identity, nil)
		}
		if err == nil {
			err = svcmgr.DropPrivileges(identity.UID, identity.GID)
		}
		if err != nil {
			streams.diagnostic("update: prepare service user: %v", err)
			return ExitFailure
		}
	}
	cfg, err := config.Load(resolved)
	if err != nil {
		streams.diagnostic("update: %v", err)
		return ExitFailure
	}

	client := update.NewClient()
	current := version.Version()
	branch := cfg.Server.Update.Branch

	switch opts.Update {
	case "help", "--help", "-h":
		latest := ""
		if release, err := client.CheckLatest(ctx, current, branch); err == nil && release != nil {
			latest = release.TagName
		}
		_, _ = fmt.Fprint(streams.Out, cli.UpdateHelp(name, current, branch, latest, opts.Lang))
		return ExitOK

	case "check":
		release, err := client.CheckLatest(ctx, current, branch)
		if err != nil {
			streams.diagnostic("update: %v", err)
			return ExitFailure
		}
		if err := saveUpdateCheckState(ctx, resolved, cfg.Server.Database, branch, current, release, time.Now().UTC()); err != nil {
			streams.diagnostic("update: save check result: %v", err)
			return ExitFailure
		}
		if release == nil {
			_, _ = fmt.Fprintf(streams.Out, "%s %s is up to date (branch %s)\n", name, current, branch)
			return ExitOK
		}
		_, _ = fmt.Fprintf(streams.Out, "Update available: %s (current %s, branch %s)\n", release.TagName, current, branch)
		_, _ = fmt.Fprintf(streams.Out, "Run '%s --update yes' to install it.\n", name)
		return ExitOK

	case "yes":
		logConfig := cfg.Logs
		logConfig.Audit.Enabled = true
		auditLog, err := logging.New(logConfig, resolved.Logs, logging.Options{Version: current, Mode: cfg.Server.Mode, ConfigDir: filepath.Dir(resolved.ConfigFile), Loki: cfg.Metrics.Loki, SensitiveValues: cfg.RedactionValues()})
		if err != nil {
			streams.diagnostic("update: open audit log: %v", err)
			return ExitFailure
		}
		defer func() { _ = auditLog.Close() }()
		audit := func(event update.ManualUpdateAuditEvent) {
			severity, result := logging.SeverityInfo, logging.ResultSuccess
			if event.Event == "update.rollback_started" || event.Event == "update.rolled_back" || event.Event == "update.rollback_completed" {
				severity = logging.SeverityWarn
			}
			if event.Event == "update.rollback_failed" {
				severity, result = logging.SeverityError, logging.ResultFailure
			}
			details := map[string]any{
				"previous_version":  event.PreviousVersion,
				"attempted_version": event.AttemptedVersion,
			}
			if event.FailureStage != "" {
				details["failure_stage"] = event.FailureStage
			}
			if event.Reason != "" {
				details["reason"] = event.Reason
			}
			auditLog.Audit(logging.AuditEntry{
				Event: event.Event, Category: logging.CategoryServer, Severity: severity,
				Actor:   logging.AuditActor{Type: logging.ActorSystem, ID: "update"},
				Details: details, Result: result,
			})
		}
		release, err := client.UpdateWithDataDirAudited(ctx, current, branch, resolved.Data, resolved.Binary, paths.ProjectName(), audit)
		if err != nil {
			streams.diagnostic("update: %v", err)
			return ExitFailure
		}
		if release == nil {
			_, _ = fmt.Fprintf(streams.Out, "%s %s is up to date (branch %s)\n", name, current, branch)
			return ExitOK
		}
		_, _ = fmt.Fprintf(streams.Out, "Updated to %s\n", release.TagName)
		return ExitOK

	case "branch":
		if len(opts.UpdateArgs) == 0 {
			streams.diagnostic("update: branch requires a name (stable, beta, or daily)")
			return ExitUsage
		}
		if err := update.SetBranch(cfg, opts.UpdateArgs[0]); err != nil {
			streams.diagnostic("update: %v", err)
			return ExitUsage
		}
		_, _ = fmt.Fprintf(streams.Out, "Update branch set to %s\n", opts.UpdateArgs[0])
		return ExitOK
	}

	streams.diagnostic("update: unknown command %q", opts.Update)
	_, _ = fmt.Fprint(streams.Err, cli.UpdateHelp(name, current, branch, "", opts.Lang))
	return ExitUsage
}

// updateRequiresServiceUser excludes help and binary installation because
// they do not write application state and the latter must replace the binary.
func updateRequiresServiceUser(opts *cli.Options) bool {
	if opts == nil {
		return false
	}
	switch opts.Update {
	case "check", "branch":
		return true
	default:
		return false
	}
}
