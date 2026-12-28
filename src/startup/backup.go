package startup

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/webappsgo/redxt/src/backup"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/security"
)

// startBackup builds the AI.md PART 22 service after the logger and
// databases are open, and before the scheduler starts its backup tasks.
func (s *Server) startBackup() {
	s.Backup = &backup.Service{
		Paths:          s.Paths,
		Config:         s.Config.Server.Backup,
		DatabaseConfig: s.Config.Server.Database,
		AppSecretsDB:   s.ServerDB,
		RestoreConfig:  s.Config.Server.Restore,
		Retention:      s.Config.Server.Backup.Retention,
		SecurityLock:   &s.securityMu,
		AfterRestore:   s.publishSecurityKeyservers,
		Logger:         s.Log,
		Audit:          &dbAuditRecorder{db: s.ServerDB, dbDir: s.Paths.DB, log: s.Log},
		Recorder:       &dbBackupRecorder{db: s.ServerDB},
	}
}

// runBackupDaily is the scheduler handler for PART 19's backup_daily
// task: a full backup, a replaced daily incremental, and the retention
// sweep, all under the configured encryption password.
func (s *Server) runBackupDaily(ctx context.Context) error {
	if s.Backup == nil {
		return nil
	}
	result, err := s.Backup.RunDaily(s.backupRunOptions())
	filename := ""
	if result != nil && result.Full != nil {
		filename = result.Full.Filename
	}
	if s.adminNotifier != nil {
		s.adminNotifier.NotifyBackupResult(ctx, err == nil, filename)
	}
	return err
}

// runBackupHourly is the scheduler handler for PART 19's backup_hourly
// task: one always-replaced hourly incremental.
func (s *Server) runBackupHourly(ctx context.Context) error {
	if s.Backup == nil {
		return nil
	}
	result, err := s.Backup.RunHourly(s.backupRunOptions())
	filename := ""
	if result != nil {
		filename = result.Filename
	}
	if s.adminNotifier != nil {
		s.adminNotifier.NotifyBackupResult(ctx, err == nil, filename)
	}
	return err
}

// backupRunOptions builds the options both scheduled tasks share. A
// scheduled run cannot prompt, so the configured password is its only
// source; when compliance is on and none is set, the service refuses the
// run and audits the refusal rather than writing a plaintext archive.
func (s *Server) backupRunOptions() backup.RunOptions {
	return backup.RunOptions{
		Password:  s.Config.Server.Backup.Encryption.Password,
		CreatedBy: "scheduler",
	}
}

// dbBackupRecorder writes one row of the backups table for every file
// the service creates, which is what makes a backup visible to the admin
// panel instead of only existing on disk.
type dbBackupRecorder struct {
	db *database.DB
}

// RecordBackup implements backup.BackupRecorder.
func (r *dbBackupRecorder) RecordBackup(rec backup.BackupRecord) error {
	_, err := database.ExecContext(context.Background(), r.db, database.TimeoutWrite,
		`INSERT INTO backups (filename, destination, size_bytes, checksum, encrypted, status, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		rec.Filename, rec.Destination, rec.SizeBytes, rec.Checksum,
		rec.Encrypted, rec.Status, rec.CreatedAt)
	return err
}

// dbAuditRecorder writes canonical backup events to audit.log first, then
// mirrors them to audit_log for queries.
type dbAuditRecorder struct {
	db    *database.DB
	dbDir string
	log   *logging.Logger
}

// RecordAudit implements backup.AuditRecorder. A failed authoritative
// file write prevents the database mirror from claiming the event.
func (r *dbAuditRecorder) RecordAudit(event, level, actor string, data map[string]any, source string) error {
	if r.log == nil {
		return errors.New("backup: audit logger is unavailable")
	}
	entryID := logging.NewULID()
	severity := logging.SeverityInfo
	result := logging.ResultSuccess
	switch level {
	case backup.LevelWarn:
		severity = logging.SeverityWarn
		result = logging.ResultFailure
	case backup.LevelError:
		severity = logging.SeverityError
		result = logging.ResultFailure
	}
	entry := logging.AuditEntry{
		ID: entryID, Time: logging.AuditTime(time.Now().UTC()), Event: event,
		Category: logging.CategoryBackup, Severity: severity,
		Actor:   logging.AuditActor{Type: logging.ActorSystem},
		Details: data, Result: result, Source: source,
	}
	if !r.log.WriteAudit(entry) {
		return nil
	}

	redacted := security.RedactMap(data)
	payload := map[string]any{"audit_id": entryID, "level": level, "data": redacted}
	if source != "" {
		payload["source"] = source
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		r.logAuditMirrorFailure(event, source, err)
		return err
	}

	db := r.db
	if r.db != nil && r.db.IsSQLite() {
		fresh, openErr := database.OpenServer(config.Database{Type: database.DriverSQLite}, filepath.Clean(r.dbDir))
		if openErr != nil {
			r.logAuditMirrorFailure(event, source, openErr)
			return openErr
		}
		defer func() { _ = fresh.Close() }()
		if err := database.EnsureServerSchema(context.Background(), fresh); err != nil {
			r.logAuditMirrorFailure(event, source, err)
			return err
		}
		db = fresh
	}
	if db == nil {
		err := errors.New("backup: audit database is unavailable")
		r.logAuditMirrorFailure(event, source, err)
		return err
	}
	_, err = database.ExecContext(context.Background(), db, database.TimeoutWrite,
		`INSERT INTO audit_log (event, actor_type, actor_id, target_type, details, created_at)
		 VALUES (?, 'system', ?, 'backup', ?, ?)`,
		event, actor, string(encoded), time.Now())
	if err != nil {
		r.logAuditMirrorFailure(event, source, err)
	}
	return err
}

func (r *dbAuditRecorder) logAuditMirrorFailure(event, source string, cause error) {
	r.log.Audit(logging.AuditEntry{
		Event: "audit.mirror_failed", Category: logging.CategoryServer,
		Severity: logging.SeverityError, Actor: logging.AuditActor{Type: logging.ActorSystem},
		Details: map[string]any{"event": event, "error": cause.Error()},
		Result:  logging.ResultFailure, Source: source,
	})
}
