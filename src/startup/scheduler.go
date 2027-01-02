package startup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/cve"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/scheduler"
	"github.com/webappsgo/redxt/src/security"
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
	nodeID, err := s.nodeIdentityID(ctx)
	if err != nil {
		return err
	}

	tz, err := time.LoadLocation(s.Config.Server.Scheduler.Timezone)
	if err != nil {
		tz = time.UTC
	}

	sched := scheduler.New(s.ServerDB, nodeID, tz, s.Config.Server.Scheduler.CatchUpWindow.Duration(), s.Metrics, s.Log)
	sched.SetErrorHandler(func(ctx context.Context, name string, _ error) {
		if name == "backup_daily" || name == "backup_hourly" {
			return
		}
		if s.adminNotifier != nil {
			s.adminNotifier.NotifySchedulerFailure(ctx, name)
		}
	})
	health.RefreshRegistered()

	tasks := s.Config.Server.Scheduler.Tasks
	for name, task := range tasks {
		deadline, err := scheduler.TaskDeadline(task.Schedule, tz)
		if err != nil {
			return fmt.Errorf("derive scheduler deadline for %s: %w", name, err)
		}
		task.Timeout = config.Duration(deadline)
		tasks[name] = task
	}
	if s.TFTP != nil {
		if def, ok := tasks["tftp_agent_policy_refresh"]; ok {
			if err := sched.Register(configuredTask("tftp_agent_policy_refresh", def, s.refreshTFTPPolicy)); err != nil {
				return err
			}
		}
	}

	if def, ok := tasks["session_cleanup"]; ok {
		if err := sched.Register(configuredTask("session_cleanup", def, s.cleanupExpiredSessions)); err != nil {
			return err
		}
	}
	if def, ok := tasks["webhook_delivery"]; ok {
		if err := sched.Register(configuredTask("webhook_delivery", def, s.deliverQueuedWebhooks)); err != nil {
			return err
		}
	}
	if def, ok := tasks["token_cleanup"]; ok {
		if err := sched.Register(configuredTask("token_cleanup", def, s.cleanupExpiredTokens)); err != nil {
			return err
		}
	}
	if def, ok := tasks["dhcp_lease_expiry"]; ok && s.UsersDB != nil {
		if err := sched.Register(configuredTask("dhcp_lease_expiry", def, s.expireDHCPLeases)); err != nil {
			return err
		}
	}
	if def, ok := tasks["public_ip_refresh"]; ok {
		if err := sched.Register(configuredTask("public_ip_refresh", def, s.refreshPublicIPs)); err != nil {
			return err
		}
	}
	if s.UsersDB != nil && s.EncryptionKeys != nil {
		if def, ok := tasks["dns_secondary_sync"]; ok {
			if err := sched.Register(configuredTask("dns_secondary_sync", def, s.syncSecondaryZones)); err != nil {
				return err
			}
		}
	}
	if s.DNSRootHints != nil {
		if def, ok := tasks["dns_root_hints_refresh"]; ok {
			if err := sched.Register(configuredTask("dns_root_hints_refresh", def, s.refreshDNSRootHints)); err != nil {
				return err
			}
		}
	}
	if s.UsersDB != nil {
		if def, ok := tasks["dnssec_integrity"]; ok {
			if err := sched.Register(configuredTask("dnssec_integrity", def, s.checkDNSSECIntegrity)); err != nil {
				return err
			}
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
		if def, ok := tasks["custom_domain_ssl_renewal"]; ok {
			if err := sched.Register(configuredTask("custom_domain_ssl_renewal", def, s.renewCustomDomainSSL)); err != nil {
				return err
			}
		}
		if def, ok := tasks["custom_domain_verification"]; ok {
			if err := sched.Register(configuredTask("custom_domain_verification", def, s.retryCustomDomainVerification)); err != nil {
				return err
			}
		}
		if def, ok := tasks["custom_domain_cleanup"]; ok {
			if err := sched.Register(configuredTask("custom_domain_cleanup", def, s.cleanupCustomDomains)); err != nil {
				return err
			}
		}
	}
	if def, ok := tasks["security_cleanup"]; ok {
		if err := sched.Register(configuredTask("security_cleanup", def, s.cleanupSecurityReports)); err != nil {
			return err
		}
	}
	if def, ok := tasks["ip_block_cleanup"]; ok {
		if err := sched.Register(configuredTask("ip_block_cleanup", def, s.cleanupExpiredIPBlocks)); err != nil {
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
			if s.DNSResolver != nil {
				s.DNSResolver.ProbeForwarders(ctx)
				s.recordDNSForwarderMetrics()
			}
			refreshHealthSnapshot(ctx, s.refreshHealthSnapshot)
			return nil
		}
		if err := sched.Register(configuredTask("health_probe", def, run)); err != nil {
			return err
		}
	}
	if def, ok := tasks["database_check"]; ok {
		if err := sched.Register(configuredTask("database_check", def, s.runDatabaseCheck)); err != nil {
			return err
		}
	}
	if def, ok := tasks["disk_check"]; ok {
		if err := sched.Register(configuredTask("disk_check", def, s.runDiskCheck)); err != nil {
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
	if s.CVE != nil {
		if def, ok := tasks["cve_update"]; ok {
			if err := sched.Register(configuredTask("cve_update", def, s.refreshCVE)); err != nil {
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
	s.startInitialPublicIPRefresh(ctx)
	if s.UsersDB != nil && s.EncryptionKeys != nil {
		if err := sched.RunNow("dns_secondary_sync"); err != nil && !errors.Is(err, scheduler.ErrTaskNotFound) {
			return err
		}
	}
	if rootRefresh, exists := s.Config.Server.Scheduler.Tasks["dns_root_hints_refresh"]; exists && rootRefresh.Enabled && s.DNSRootHints != nil {
		if err := sched.RunNow("dns_root_hints_refresh"); err != nil && !errors.Is(err, scheduler.ErrTaskNotFound) {
			return err
		}
	}
	s.refreshHealthSnapshot(ctx)
	return nil
}

func (s *Server) reloadSchedulerConfiguration(ctx context.Context, previous, next config.Scheduler) error {
	if s.scheduler == nil {
		return nil
	}
	timezone, err := time.LoadLocation(next.Timezone)
	if err != nil {
		return fmt.Errorf("load reloaded scheduler timezone: %w", err)
	}
	updates := make([]scheduler.TaskSettings, 0)
	for name, settings := range next.Tasks {
		old, exists := previous.Tasks[name]
		if exists && old.Schedule == settings.Schedule && old.Enabled == settings.Enabled {
			continue
		}
		deadline, err := scheduler.TaskDeadline(settings.Schedule, timezone)
		if err != nil {
			return fmt.Errorf("derive scheduler deadline for %s: %w", name, err)
		}
		updates = append(updates, scheduler.TaskSettings{
			Name: name, Schedule: settings.Schedule, Enabled: settings.Enabled,
			RetryOnFail: settings.RetryOnFail, RetryDelay: settings.RetryDelay.Duration(), Timeout: deadline,
		})
	}
	if err := s.scheduler.Reconfigure(ctx, timezone, next.CatchUpWindow.Duration(), updates); err != nil {
		return fmt.Errorf("apply reloaded scheduler settings: %w", err)
	}
	return nil
}

func (s *Server) refreshDNSRootHints(ctx context.Context) error {
	if s.DNSRootHints == nil {
		return nil
	}
	return s.DNSRootHints.RefreshIfDue(ctx)
}

func (s *Server) processPrivacyRequests(workerID string) scheduler.Handler {
	return func(ctx context.Context) error {
		worker, err := service.New(service.Options{
			Store: store.NewWithServerDB(s.UsersDB, s.ServerDB), Config: s.Config, DataDir: s.Paths.Data,
			PrivacyAudit: s.recordPrivacyAudit,
		})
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
		PrivacyAudit: s.recordPrivacyAudit,
	})
	if err != nil {
		return err
	}
	return worker.CleanupPrivacyRequests(ctx)
}

func (s *Server) renewCustomDomainSSL(ctx context.Context) error {
	if s.UsersDB == nil {
		return nil
	}
	worker, err := service.New(service.Options{
		Store: store.New(s.UsersDB), Config: s.Config, KeyRing: s.EncryptionKeys,
	})
	if err != nil {
		return err
	}
	worker.SetCertManager(s.SSL)
	_, err = worker.RenewCertificates(ctx)
	return err
}

func (s *Server) retryCustomDomainVerification(ctx context.Context) error {
	if s.UsersDB == nil {
		return nil
	}
	worker, err := service.New(service.Options{
		Store: store.New(s.UsersDB), Config: s.Config, KeyRing: s.EncryptionKeys,
	})
	if err != nil {
		return err
	}
	worker.SetCertManager(s.SSL)
	_, err = worker.RetryPendingDomainVerifications(ctx)
	return err
}

func (s *Server) cleanupCustomDomains(ctx context.Context) error {
	if s.UsersDB == nil {
		return nil
	}
	worker, err := service.New(service.Options{
		Store: store.New(s.UsersDB), Config: s.Config, KeyRing: s.EncryptionKeys,
	})
	if err != nil {
		return err
	}
	worker.SetCertManager(s.SSL)
	_, err = worker.CleanupExpiredDomains(ctx)
	return err
}

// configuredTask applies the persisted task settings and PART 19's
// cluster scope to each built-in task before it enters the scheduler.
func configuredTask(name string, def config.SchedulerTask, run scheduler.Handler) scheduler.Task {
	task := scheduler.Task{
		Name:         name,
		Description:  def.Description,
		Schedule:     def.Schedule,
		Enabled:      def.Enabled,
		ClusterAware: scheduler.IsGlobalTask(name),
		RetryOnFail:  def.RetryOnFail,
		RetryDelay:   def.RetryDelay.Duration(),
		Timeout:      def.Timeout.Duration(),
		Run:          run,
	}
	if name == "cve_update" && def.RetryOnFail {
		task.RetryDelays = []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute}
		task.RetryIf = cve.IsRetryable
	}
	return task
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
	now := time.Now()
	if s.ServerDB != nil {
		if _, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
			`DELETE FROM admin_sessions WHERE expires_at < ?`, now); err != nil {
			return err
		}
	}
	if s.UsersDB != nil {
		_, err := database.ExecContext(ctx, s.UsersDB, database.TimeoutWrite,
			`DELETE FROM user_sessions WHERE expires_at < ?`, now.UTC().Unix())
		return err
	}
	return nil
}

func (s *Server) expireDHCPLeases(ctx context.Context) error {
	if s.UsersDB == nil {
		return nil
	}
	dhcpStore := store.New(s.UsersDB)
	for {
		expired, err := dhcpStore.ExpireOrgDHCPLeases(ctx, time.Now().UTC(), 500)
		if err != nil {
			return err
		}
		if expired < 500 {
			return nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// cleanupExpiredTokens removes expired tokens, delivery views and
// authentication ceremony state, including proofs and pending credentials.
func (s *Server) cleanupExpiredTokens(ctx context.Context) error {
	now := time.Now()
	if s.UsersDB != nil {
		if _, err := database.ExecContext(ctx, s.UsersDB, database.TimeoutWrite,
			`DELETE FROM tokens WHERE expires_at IS NOT NULL AND expires_at < ?`, now); err != nil {
			return err
		}
		if _, err := database.ExecContext(ctx, s.UsersDB, database.TimeoutWrite,
			`DELETE FROM query_logs WHERE retention_until IS NOT NULL AND retention_until <= ?`, database.FormatTime(now.UTC())); err != nil {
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
		for _, cleanup := range []struct {
			query string
			value any
		}{
			{query: `DELETE FROM totp_secrets WHERE state != 'active' AND pending_expires_at IS NOT NULL AND pending_expires_at <= ?`, value: now.UTC().Unix()},
			{query: `DELETE FROM passkeys WHERE confirmed = 0 AND pending_expires_at IS NOT NULL AND pending_expires_at <= ?`, value: database.FormatTime(now.UTC())},
		} {
			if _, err := database.ExecContext(ctx, s.UsersDB, database.TimeoutWrite, cleanup.query, cleanup.value); err != nil {
				return err
			}
		}
	}
	if _, err := database.DeleteExpiredDeliveryViews(ctx, s.ServerDB, now.UTC()); err != nil {
		return err
	}
	_, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`DELETE FROM captcha_challenges WHERE expires_at <= ?`, database.FormatTime(now.UTC()))
	return err
}

// cleanupSecurityReports removes only closed reports after their configured
// retention interval. Open reports and the independent thanks records remain.
func (s *Server) cleanupSecurityReports(ctx context.Context) error {
	now := time.Now().UTC()
	if _, err := database.PrunePreviousEncryptionKey(ctx, s.ServerDB, now); err != nil {
		return err
	}
	if _, err := database.PrunePreviousSecret(ctx, s.ServerDB, security.SecretInstallation, now); err != nil {
		return err
	}
	if _, err := database.PruneSecrets(ctx, s.ServerDB, now); err != nil {
		return err
	}
	if err := database.CleanupLearnedOrigins(ctx, s.ServerDB, now); err != nil {
		return err
	}
	if s.URLVars != nil {
		s.refreshTrustedProxyScheme(ctx)
	}
	retention := s.Config.Server.Security.Reports.Retention.Duration()
	if retention <= 0 {
		return fmt.Errorf("security report retention must be positive")
	}
	cutoff := time.Now().UTC().Add(-retention)
	_, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`DELETE FROM security_reports WHERE closed_at IS NOT NULL AND closed_at < ?`, database.FormatTime(cutoff))
	if err != nil {
		return err
	}
	loginCutoff := time.Now().UTC().Add(-24 * time.Hour)
	loginCutoffText := database.FormatTime(loginCutoff)
	for _, statement := range []string{
		`DELETE FROM failed_login_attempts WHERE (failed_at IS NOT NULL AND failed_at < ?) OR (failed_at IS NULL AND created_at < ?)`,
		`DELETE FROM login_detection_events WHERE detected_at < ?`,
		`DELETE FROM login_throttles WHERE expires_at <= ?`,
	} {
		args := []any{loginCutoffText}
		if strings.Count(statement, "?") == 2 {
			args = append(args, loginCutoffText)
		}
		if _, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite, statement, args...); err != nil {
			return err
		}
	}
	blockRetention := s.Config.Server.Security.IPBlock.HistoryRetentionDays
	if blockRetention < 1 || blockRetention > 3650 {
		return fmt.Errorf("IP block history retention must be between 1 and 3650 days")
	}
	blockCutoff := time.Now().UTC().AddDate(0, 0, -blockRetention)
	if _, err := database.ExecContext(ctx, s.ServerDB, database.TimeoutWrite,
		`DELETE FROM ip_block_history WHERE block_type <> 'permanent' AND COALESCE(released_at, expires_at) IS NOT NULL AND COALESCE(released_at, expires_at) < ?`,
		database.FormatTime(blockCutoff)); err != nil {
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

func (s *Server) cleanupExpiredIPBlocks(ctx context.Context) error {
	now := database.FormatTime(time.Now().UTC())
	err := database.WithTransaction(ctx, s.ServerDB, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO ip_block_history (cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at)
			 SELECT cidr, reason, source, block_type, offense_count, created_by, created_at, expires_at FROM ip_blocks
			 WHERE expires_at IS NOT NULL AND expires_at <= ?`, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM ip_blocks WHERE expires_at IS NOT NULL AND expires_at <= ?`, now)
		return err
	})
	if err != nil {
		return err
	}
	entries, err := loadIPBlockEntries(ctx, s.ServerDB)
	if err != nil {
		return err
	}
	return s.ipBlockLookup.Load(entries)
}

// clusterHeartbeat writes this node's cluster_nodes row, per PART 19's
// "cluster_heartbeat" task and PART 10's heartbeat model.
func (s *Server) clusterHeartbeat(ctx context.Context) error {
	nodeID, err := s.nodeIdentityID(ctx)
	if err != nil {
		return err
	}
	s.refreshTrustedProxyScheme(ctx)
	learnedOriginsVersion, err := database.LearnedOriginsVersion(ctx, s.ServerDB)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	displayName := strings.TrimSpace(s.Config.Server.Cluster.DisplayName)
	if displayName == "" {
		displayName = host
	}
	systemInfo, databaseInfo, torInfo, telemetryAt := s.clusterTelemetry(ctx)
	uptimeSeconds := int64(0)
	if !s.Started.IsZero() && telemetryAt.After(s.Started) {
		uptimeSeconds = int64(telemetryAt.Sub(s.Started) / time.Second)
	}
	if err := database.Heartbeat(ctx, s.ServerDB, database.Node{
		ID:                    nodeID,
		DisplayName:           displayName,
		Hostname:              host,
		PublicURL:             s.Config.Server.Cluster.PublicURL,
		AppVersion:            version.Version(),
		CommitHash:            version.Commit(),
		LearnedOriginsVersion: learnedOriginsVersion,
		UptimeSeconds:         uptimeSeconds,
		SystemInfo:            systemInfo,
		DatabaseInfo:          databaseInfo,
		TorInfo:               torInfo,
		TelemetryAt:           telemetryAt,
	}); err != nil {
		return err
	}
	if s.ServerDB.Driver() == database.DriverPostgres {
		if _, _, err := database.ElectClusterPrimary(ctx, s.ServerDB, time.Now().UTC()); err != nil {
			return err
		}
	}
	return nil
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

func refreshHealthSnapshot(ctx context.Context, refresh func(context.Context)) {
	health.RefreshRegistered()
	refresh(ctx)
}
