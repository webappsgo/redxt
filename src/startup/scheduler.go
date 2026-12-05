package startup

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

// startScheduler builds and starts the AI.md PART 19 internal task
// scheduler, registering every built-in task this build can already
// perform end to end. A task whose subsystem does not exist yet
// (cve_update) remains unregistered rather than wired to a stub.
func (s *Server) startScheduler(ctx context.Context) error {
	if s.ServerDB == nil {
		return nil
	}
	nodeID, err := database.NodeID(ctx, s.ServerDB)
	if err != nil {
		return err
	}

	tz, err := time.LoadLocation(s.Config.Server.Scheduler.Timezone)
	if err != nil {
		tz = time.UTC
	}

	sched := scheduler.New(s.ServerDB, nodeID, tz, s.Config.Server.Scheduler.CatchUpWindow.Duration(), s.Metrics, s.Log)
	health.RefreshRegistered()

	tasks := s.Config.Server.Scheduler.Tasks

	if def, ok := tasks["session_cleanup"]; ok {
		if err := sched.Register(configuredTask("session_cleanup", def, s.cleanupExpiredSessions)); err != nil {
			return err
		}
	}
	if def, ok := tasks["token_cleanup"]; ok {
		if err := sched.Register(configuredTask("token_cleanup", def, s.cleanupExpiredTokens)); err != nil {
			return err
		}
	}
	if s.UsersDB != nil {
		if def, ok := tasks["privacy_request_worker"]; ok {
			if err := sched.Register(configuredTask("privacy_request_worker", def, s.processPrivacyRequests(nodeID))); err != nil {
				return err
			}
		}
		if def, ok := tasks["privacy_request_cleanup"]; ok {
			if err := sched.Register(configuredTask("privacy_request_cleanup", def, s.cleanupPrivacyRequests)); err != nil {
				return err
			}
		}
	}
	if def, ok := tasks["security_cleanup"]; ok {
		if err := sched.Register(configuredTask("security_cleanup", def, s.cleanupSecurityReports)); err != nil {
			return err
		}
	}
	if def, ok := tasks["keyserver_retry"]; ok {
		if err := sched.Register(configuredTask("keyserver_retry", def, s.retrySecurityKeyservers)); err != nil {
			return err
		}
	}
	if def, ok := tasks["log_rotation"]; ok {
		run := func(context.Context) error { return s.Log.Reopen() }
		if err := sched.Register(configuredTask("log_rotation", def, run)); err != nil {
			return err
		}
	}
	if def, ok := tasks["cluster_heartbeat"]; ok {
		if err := sched.Register(configuredTask("cluster_heartbeat", def, s.clusterHeartbeat)); err != nil {
			return err
		}
	}
	if def, ok := tasks["cluster_prune"]; ok {
		if err := sched.Register(configuredTask("cluster_prune", def, func(ctx context.Context) error {
			return s.pruneClusterNodes(ctx, nodeID)
		})); err != nil {
			return err
		}
	}
	if def, ok := tasks["healthcheck_self"]; ok {
		if err := sched.Register(configuredTask("healthcheck_self", def, s.selfHealthCheck)); err != nil {
			return err
		}
	}
	if def, ok := tasks["health_probe"]; ok {
		run := func(ctx context.Context) error {
			s.refreshHealthSnapshot(ctx)
			return nil
		}
		if err := sched.Register(configuredTask("health_probe", def, run)); err != nil {
			return err
		}
	}
	if s.GeoIP != nil {
		if def, ok := tasks["geoip_update"]; ok {
			if err := sched.Register(configuredTask("geoip_update", def, s.refreshGeoIP)); err != nil {
				return err
			}
		}
	}
	if s.Blocklists != nil {
		if def, ok := tasks["blocklist_update"]; ok {
			run := func(ctx context.Context) error {
				settings := s.Config.Server.Security.Blocklists
				if !settings.Enabled || !settings.AutoUpdate {
					return nil
				}
				return s.refreshBlocklists(ctx, false)
			}
			if err := sched.Register(configuredTask("blocklist_update", def, run)); err != nil {
				return err
			}
		}
	}
	if def, ok := tasks["update_check"]; ok {
		if err := sched.Register(configuredTask("update_check", def, s.checkForUpdate)); err != nil {
			return err
		}
	}
	if s.Backup != nil {
		if def, ok := tasks["backup_daily"]; ok {
			if err := sched.Register(configuredTask("backup_daily", def, s.runBackupDaily)); err != nil {
				return err
			}
		}
		if def, ok := tasks["backup_hourly"]; ok {
			if err := sched.Register(configuredTask("backup_hourly", def, s.runBackupHourly)); err != nil {
				return err
			}
		}
	}
	tor, i2p, _, _ := s.overlaySnapshot()
	if tor != nil {
		if def, ok := tasks["tor_health"]; ok {
			if err := sched.Register(configuredTask("tor_health", def, s.torHealth)); err != nil {
				return err
			}
		}
	}
	if i2p != nil {
		if def, ok := tasks["i2p_health"]; ok {
			if err := sched.Register(configuredTask("i2p_health", def, s.i2pHealth)); err != nil {
				return err
			}
		}
	}
	if s.SSL != nil {
		if def, ok := tasks["ssl_renewal"]; ok {
			run := func(ctx context.Context) error {
				_, err := s.SSL.RenewAll(ctx, time.Now())
				return err
			}
			if err := sched.Register(configuredTask("ssl_renewal", def, run)); err != nil {
				return err
			}
		}
	}

	if err := sched.Start(ctx); err != nil {
		return err
	}
	s.scheduler = sched
	s.refreshHealthSnapshot(ctx)
	return nil
}

func (s *Server) processPrivacyRequests(workerID string) scheduler.Handler {
	return func(ctx context.Context) error {
		worker, err := service.New(service.Options{Store: store.New(s.UsersDB), Config: s.Config, DataDir: s.Paths.Data})
		if err != nil {
			return err
		}
		if _, err := worker.ProcessPrivacyExport(ctx, workerID); err != nil {
			return err
		}
		_, err = worker.ProcessPrivacyDeletion(ctx, workerID)
		return err
	}
}

func (s *Server) cleanupPrivacyRequests(ctx context.Context) error {
	if s.UsersDB == nil {
		return nil
	}
	worker, err := service.New(service.Options{
		Store: store.New(s.UsersDB), Config: s.Config, DataDir: s.Paths.Data,
	})
	if err != nil {
		return err
	}
	return worker.CleanupPrivacyRequests(ctx)
}

// configuredTask applies the persisted task settings and PART 19's
// cluster scope to each built-in task before it enters the scheduler.
func configuredTask(name string, def config.SchedulerTask, run scheduler.Handler) scheduler.Task {
	return scheduler.Task{
		Name:         name,
		Schedule:     def.Schedule,
		Enabled:      def.Enabled,
		ClusterAware: scheduler.IsGlobalTask(name),
		RetryOnFail:  def.RetryOnFail,
		RetryDelay:   def.RetryDelay.Duration(),
		Run:          run,
	}
}

// stopScheduler drains any in-flight task run before the databases it
// depends on close, mirroring the HTTP listener's own drain-before-close
// ordering in Shutdown.
func (s *Server) stopScheduler() error {
	if s.scheduler == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := s.scheduler.Stop(ctx)
	s.scheduler = nil
	return err
}

// cleanupExpiredSessions deletes expired admin and end-user sessions,
// per PART 19's "session_cleanup" task.
func (s *Server) cleanupExpiredSessions(ctx context.Context) error {
	if s.UsersDB == nil {
		return nil
	}
	now := time.Now()
	if _, err := database.ExecContext(ctx, s.UsersDB, database.TimeoutWrite,
		`DELETE FROM admin_sessions WHERE expires_at < ?`, now); err != nil {
		return err
	}
	_, err := database.ExecContext(ctx, s.UsersDB, database.TimeoutWrite,
		`DELETE FROM user_sessions WHERE expires_at < ?`, now)
	return err
}

// cleanupExpiredTokens removes expired tokens and authentication ceremony
// state, including used or expired shared proofs and pending credentials.
func (s *Server) cleanupExpiredTokens(ctx context.Context) error {
	now := time.Now()
	if s.UsersDB != nil {
		if _, err := database.ExecContext(ctx, s.UsersDB, database.TimeoutWrite,
			`DELETE FROM tokens WHERE expires_at IS NOT NULL AND expires_at < ?`, now); err != nil {
			return err
		}
		for _, query := range []string{
			`DELETE FROM webauthn_challenges WHERE used_at IS NOT NULL OR expires_at <= ?`,
			`DELETE FROM reauth_proofs WHERE used_at IS NOT NULL OR expires_at <= ?`,
			`DELETE FROM recovery_acknowledgements WHERE used_at IS NOT NULL OR expires_at <= ?`,
		} {
			if _, err := database.ExecContext(ctx, s.UsersDB, database.TimeoutWrite, query, now.UTC().Unix()); err != nil {
				return err
			}
		}
		if _, err := database.ExecContext(ctx, s.UsersDB, database.TimeoutWrite,
			`DELETE FROM recovery_keys WHERE state = 'pending_ack' AND created_at <= ?`, now.UTC().Add(-15*time.Minute).Unix()); err != nil {
			return err
		}
		for _, query := range []string{
			`DELETE FROM totp_secrets WHERE confirmed = 0 AND pending_expires_at IS NOT NULL AND pending_expires_at <= ?`,
			`DELETE FROM passkeys WHERE confirmed = 0 AND pending_expires_at IS NOT NULL AND pending_expires_at <= ?`,
		} {
			if _, err := database.ExecContext(ctx, s.UsersDB, database.TimeoutWrite, query, database.FormatTime(now.UTC())); err != nil {
				return err
			}
		}
	}
	_, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`DELETE FROM captcha_challenges WHERE expires_at <= ?`, database.FormatTime(now.UTC()))
	return err
}

// cleanupSecurityReports removes only closed reports after their configured
// retention interval. Open reports and the independent thanks records remain.
func (s *Server) cleanupSecurityReports(ctx context.Context) error {
	retention := s.Config.Server.Security.Reports.RetentionDays
	if retention <= 0 {
		return fmt.Errorf("security report retention must be positive")
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retention)
	_, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`DELETE FROM security_reports WHERE closed_at IS NOT NULL AND closed_at < ?`, database.FormatTime(cutoff))
	if err != nil {
		return err
	}
	var rotatedRaw any
	err = database.QueryRowContext(ctx, s.ServerDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&rotatedRaw)
	}, `SELECT last_rotated_at FROM security_keypair WHERE id = 1`)
	if err != nil && !database.IsNotFound(err) {
		return err
	}
	rotatedAt := database.ScanTime(rotatedRaw)
	if !rotatedAt.IsZero() && !time.Now().UTC().Before(rotatedAt.Add(30*24*time.Hour)) {
		oldPrivateKey := filepath.Join(s.Paths.Config, "security", "pgp.priv.old.asc.enc")
		if err := os.Remove(oldPrivateKey); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove retired security key: %w", err)
		}
	}
	return nil
}

// clusterHeartbeat writes this node's cluster_nodes row, per PART 19's
// "cluster_heartbeat" task and PART 10's heartbeat model.
func (s *Server) clusterHeartbeat(ctx context.Context) error {
	nodeID, err := database.NodeID(ctx, s.ServerDB)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	return database.Heartbeat(ctx, s.ServerDB, database.Node{
		ID:         nodeID,
		Hostname:   host,
		AppVersion: version.Version(),
		CommitHash: version.Commit(),
	})
}

// selfHealthCheck confirms both database pools are reachable, per
// PART 19's "healthcheck_self" task. A failure here is recorded to
// scheduler_history the same as any other task failure, which is what
// makes it visible to an operator watching the scheduler admin panel.
func (s *Server) selfHealthCheck(ctx context.Context) error {
	if err := s.ServerDB.PingContext(ctx); err != nil {
		return err
	}
	if s.UsersDB == nil {
		return nil
	}
	return s.UsersDB.PingContext(ctx)
}
