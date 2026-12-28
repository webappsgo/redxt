package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/paths"
)

// DefaultDiskThreshold is the disk-usage percentage a scheduled backup
// aborts above when server.backup.disk_threshold is left at zero.
const DefaultDiskThreshold = 90

// defaultCreatedBy names a scheduled backup's actor when the caller leaves
// CreateOptions/RunOptions.CreatedBy empty.
const defaultCreatedBy = "system"

// Service is the entry point for every operation this package exposes. The
// zero value is usable once Paths, Config, and Retention are set; Logger,
// Audit, Recorder, and Now are optional.
type Service struct {
	// Project is the app name used in every filename this package builds.
	// Empty resolves to paths.ProjectName().
	Project        string
	Paths          paths.Paths
	Config         config.Backup
	DatabaseConfig config.Database
	AppSecretsDB   *database.DB
	RestoreConfig  config.Restore
	// Retention is server.backup.retention, per AI.md PART 22.
	Retention config.BackupRetention
	Logger    Logger
	Audit     AuditRecorder
	Recorder  BackupRecorder
	// Admin performs the credential clear RunSetup needs. Required only
	// for RunSetup; every other method ignores it.
	Admin AdminRecovery
	// SecurityLock coordinates key files with report submission and rotation.
	SecurityLock sync.Locker
	// AfterRestore republishes restored security material when configured.
	AfterRestore func(context.Context) error
	// Now overrides time.Now for tests. Nil uses the real clock.
	Now         func() time.Time
	retentionMu sync.RWMutex
	// DiskUsage overrides filesystem capacity lookup in tests. Nil uses the
	// platform implementation.
	DiskUsage func(string) (uint64, uint64, error)
}

func (s *Service) logger() Logger {
	if s.Logger == nil {
		return nopLogger{}
	}
	return s.Logger
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) project() string {
	if s.Project != "" {
		return s.Project
	}
	return paths.ProjectName()
}

func (s *Service) restoreLimits() RestoreLimits {
	r := s.RestoreConfig
	return RestoreLimits{
		MaxArchiveSize: int64(r.MaxArchiveSize), MaxExpandedSize: int64(r.MaxExpandedSize),
		MaxFiles: r.MaxFiles, MaxPathLength: r.MaxPathLength,
	}.withDefaults()
}

// SetRetention applies an admin update to later retention sweeps.
func (s *Service) SetRetention(retention config.BackupRetention) {
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	s.Retention = retention
}

func (s *Service) verify(path, password string) (VerifyReport, error) {
	return VerifyWithLimits(path, password, s.restoreLimits())
}

func (s *Service) collectEntries(opts CollectOptions) ([]fileEntry, []string, error) {
	if s.SecurityLock != nil {
		s.SecurityLock.Lock()
		defer s.SecurityLock.Unlock()
	}
	driver := config.NormalizeDatabaseDriver(s.DatabaseConfig.Type)
	if driver == "" {
		driver = database.DriverSQLite
	}
	if driver != database.DriverSQLite && s.AppSecretsDB == nil {
		return nil, nil, fmt.Errorf("backup: live %s database is required to export app_secrets", driver)
	}
	if s.AppSecretsDB != nil && driver != database.DriverSQLite {
		opts.AppSecretsDB = s.AppSecretsDB
	}
	if driver != database.DriverSQLite {
		s.logger().Infof("backup: remote database driver %s is backed up by its database provider", driver)
	}
	return collectEntries(s.Paths, opts)
}

func actorOr(actor string) string {
	if actor == "" {
		return defaultCreatedBy
	}
	return actor
}

// CreateOptions drives Service.CreateManual, the `--maintenance backup
// [filename]` command.
type CreateOptions struct {
	// Filename overrides the generated timestamped name. Empty uses
	// ManualFilename.
	Filename    string
	Password    string
	IncludeSSL  bool
	IncludeData bool
	CreatedBy   string
	AuditSource string
}

// RunOptions drives the two scheduler-facing entry points, RunDaily and
// RunHourly.
type RunOptions struct {
	Password    string
	IncludeSSL  bool
	IncludeData bool
	CreatedBy   string
}

// CreateManual implements `{project_name} --maintenance backup [filename]`:
// one verified, retention-counted backup file.
func (s *Service) CreateManual(opts CreateOptions) (*Result, error) {
	if s.Config.Compliance.Enabled && opts.Password == "" {
		s.auditFromSource(EventFailed, LevelError, actorOr(opts.CreatedBy), map[string]any{"error": ErrComplianceNoPassword.Error()}, opts.AuditSource)
		return nil, ErrComplianceNoPassword
	}

	encrypted := opts.Password != ""
	filename := opts.Filename
	if filename == "" {
		filename = ManualFilename(s.project(), s.now(), encrypted)
	}

	res, err := s.createAndVerify(filename, opts.Password, CollectOptions{
		IncludeSSL:  opts.IncludeSSL,
		IncludeData: opts.IncludeData,
	}, actorOr(opts.CreatedBy), opts.AuditSource)
	if err != nil {
		return nil, err
	}

	if _, rerr := s.applyRetentionSweep(actorOr(opts.CreatedBy), opts.Password, opts.AuditSource); rerr != nil {
		s.logger().Warnf("backup: retention sweep after manual backup: %v", rerr)
	}
	return res, nil
}

// RunDaily implements the backup_daily task's 02:00 flow from AI.md PART
// 22 "Backup Creation Flow" in its exact numbered order.
func (s *Service) RunDaily(opts RunOptions) (*DailyResult, error) {
	actor := actorOr(opts.CreatedBy)
	collect := CollectOptions{IncludeSSL: opts.IncludeSSL, IncludeData: opts.IncludeData}

	// Step 0: resolve and prove writable the cached backup directory.
	if err := s.ensureBackupDir(); err != nil {
		s.audit(EventFailed, LevelError, actor, map[string]any{"error": err.Error()})
		return nil, err
	}

	// Step 1: remove incomplete or unverifiable leftovers; valid backups are untouched.
	deleted, err := s.cleanupStagedFiles(opts.Password)
	if err != nil {
		s.audit(EventFailed, LevelError, actor, map[string]any{"error": err.Error()})
		return nil, err
	}
	for _, filename := range deleted {
		s.audit(EventDeleted, LevelInfo, actor, map[string]any{"filename": filename})
	}

	// Step 2: disk-pressure guard.
	mostRecentSize := s.mostRecentFullSize()
	ok, free, usedPct, err := s.checkDiskSpace(mostRecentSize)
	if err != nil {
		s.logger().Warnf("backup: disk usage check: %v", err)
	} else if !ok {
		threshold := s.diskThreshold()
		s.audit(EventSkippedDiskFull, LevelError, actor, map[string]any{
			"free_bytes":   free,
			"used_percent": usedPct,
			"threshold":    threshold,
		})
		return nil, ErrDiskFull
	}

	t0 := s.now().UTC()
	result := &DailyResult{Deleted: deleted}
	entries, contents, collectErr := s.collectEntries(collect)
	if collectErr != nil {
		s.audit(EventFailed, LevelError, actor, map[string]any{"error": collectErr.Error()})
		return result, collectErr
	}

	basePath := s.mostRecentFullPath()
	var dailyErr error
	if basePath != "" {
		compatible, passwordChanged, headerErr := basePasswordCompatible(basePath, opts.Password)
		if passwordChanged {
			s.logger().Infof("backup: skipping daily incremental because encryption password changed for base %s", filepath.Base(basePath))
		} else if headerErr != nil {
			s.logger().Warnf("backup: skipping daily incremental because base %s has an invalid encryption header", filepath.Base(basePath))
		} else if !compatible {
			s.logger().Warnf("backup: skipping daily incremental because base %s is not compatible", filepath.Base(basePath))
		} else if baseReport, verifyErr := s.verify(basePath, opts.Password); verifyErr != nil || (baseReport.Manifest.Type != "" && baseReport.Manifest.Type != "full") {
			s.logger().Warnf("backup: skipping daily incremental because base %s is not usable", filepath.Base(basePath))
		} else {
			dailyName := DailyIncrementalFilename(s.project(), opts.Password != "")
			result.DailyIncremental, dailyErr = s.createIncremental(dailyName, basePath, opts.Password, entries, contents, actor, t0)
		}
	}
	if dailyErr == nil && result.DailyIncremental != nil {
		s.audit(EventDailyUpdated, LevelInfo, actor, map[string]any{"filename": result.DailyIncremental.Filename})
	}
	if dailyErr != nil {
		return result, dailyErr
	}

	// The daily incremental is written before this full; both use the same T0 collection.
	fullName := FullFilename(s.project(), t0, opts.Password != "")
	fullManifest := Manifest{Type: "full", SnapshotAt: t0, Contents: contents, Files: manifestFiles(entries)}
	full, fullErr := s.createAndVerifyEntries(fullName, opts.Password, entries, fullManifest, actor, t0)
	result.Full = full
	if fullErr == nil && dailyErr == nil {
		more, rerr := s.applyRetentionSweep(actor, opts.Password, "scheduler")
		if rerr != nil {
			s.logger().Warnf("backup: post-backup retention sweep: %v", rerr)
		}
		result.RetentionApplied = true
		result.Deleted = append(result.Deleted, more...)
	}
	if fullErr != nil {
		return result, fullErr
	}
	return result, dailyErr
}

func (s *Service) ensureBackupDir() error {
	mode := os.FileMode(0o0755)
	if !paths.IsPrivileged() {
		mode = 0o0700
	}
	if err := os.MkdirAll(s.Paths.Backup, mode); err != nil {
		return fmt.Errorf("backup: create backup directory %s: %w", s.Paths.Backup, err)
	}
	if err := os.Chmod(s.Paths.Backup, mode); err != nil {
		return fmt.Errorf("backup: secure backup directory %s: %w", s.Paths.Backup, err)
	}
	probe, err := os.CreateTemp(s.Paths.Backup, ".redxt-backup-probe-*")
	if err != nil {
		return fmt.Errorf("backup: backup directory %s is not writable: %w", s.Paths.Backup, err)
	}
	probeName := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probeName)
		return fmt.Errorf("backup: close write probe in %s: %w", s.Paths.Backup, err)
	}
	if err := os.Remove(probeName); err != nil {
		return fmt.Errorf("backup: remove write probe in %s: %w", s.Paths.Backup, err)
	}
	return nil
}

func (s *Service) cleanupStagedFiles(password string) ([]string, error) {
	entries, err := os.ReadDir(s.Paths.Backup)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("backup: scan staging leftovers in %s: %w", s.Paths.Backup, err)
	}
	var removed []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), ".redxt-backup-") {
			continue
		}
		path := filepath.Join(s.Paths.Backup, entry.Name())
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return removed, fmt.Errorf("backup: remove incomplete backup %s: %w", path, err)
		}
		removed = append(removed, entry.Name())
	}
	files, err := ScanDir(s.Paths.Backup, s.project())
	if err != nil {
		return removed, err
	}
	for _, file := range files {
		if filepath.Ext(file.Name) == ".enc" {
			raw, err := os.ReadFile(file.Path)
			if err != nil {
				continue
			}
			header, modern, parseErr := parseEncryptionHeader(raw)
			if !modern {
				continue
			}
			if parseErr == nil && !keyIDMatches(password, header) {
				continue
			}
		}
		if _, err := s.verify(file.Path, password); err == nil {
			continue
		}
		if err := os.Remove(file.Path); err != nil && !os.IsNotExist(err) {
			return removed, fmt.Errorf("backup: remove unverified backup %s: %w", file.Path, err)
		}
		removed = append(removed, file.Name)
	}
	return removed, nil
}

// RunHourly implements the optional backup_hourly task: create and verify
// the hourly incremental, then apply the retention sweep after the backup.
func (s *Service) RunHourly(opts RunOptions) (*Result, error) {
	actor := actorOr(opts.CreatedBy)
	collect := CollectOptions{IncludeSSL: opts.IncludeSSL, IncludeData: opts.IncludeData}
	t0 := s.now().UTC()
	if err := s.ensureBackupDir(); err != nil {
		return nil, err
	}
	entries, contents, err := s.collectEntries(collect)
	if err != nil {
		return nil, err
	}
	basePath := s.mostRecentFullPath()
	if basePath == "" {
		return nil, ErrNoBaseBackup
	}
	name := HourlyIncrementalFilename(s.project(), opts.Password != "")
	res, err := s.createIncremental(name, basePath, opts.Password, entries, contents, actor, t0)
	if err != nil {
		return nil, err
	}
	if _, rerr := s.applyRetentionSweep(actor, opts.Password, "scheduler"); rerr != nil {
		s.logger().Warnf("backup: retention sweep after hourly backup: %v", rerr)
	}
	return res, nil
}

func (s *Service) createIncremental(filename, basePath, password string, entries []fileEntry, contents []string, actor string, snapshotAt time.Time) (*Result, error) {
	baseReport, err := s.verify(basePath, password)
	if err != nil {
		return nil, err
	}
	if baseReport.Manifest.Type == "incremental" {
		return nil, fmt.Errorf("backup: incremental base %s is not a full backup", filepath.Base(basePath))
	}
	changed, deleted, err := incrementalEntries(entries, baseReport.Manifest.Files)
	if err != nil {
		return nil, err
	}
	baseBytes, err := os.ReadFile(basePath)
	if err != nil {
		return nil, fmt.Errorf("backup: read incremental base: %w", err)
	}
	baseHash := sha256.Sum256(baseBytes)
	manifest := Manifest{
		Type:       "incremental",
		SnapshotAt: snapshotAt,
		BaseBackup: filepath.Base(basePath),
		BaseSHA256: hex.EncodeToString(baseHash[:]),
		Deleted:    deleted,
		Files:      manifestFiles(changed),
		Contents:   contents,
	}
	return s.createAndVerifyEntries(filename, password, changed, manifest, actor, snapshotAt)
}

// create builds, optionally encrypts, and writes one backup file. It does
// not verify or record — createAndVerify wraps this with both.
func (s *Service) create(filename, password string, opts CollectOptions, createdBy string) (*Result, error) {
	entries, contents, err := s.collectEntries(opts)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	return s.createEntries(filename, password, entries, Manifest{Type: "full", SnapshotAt: now, Contents: contents}, createdBy, now)
}

func (s *Service) createEntries(filename, password string, entries []fileEntry, manifest Manifest, createdBy string, now time.Time) (*Result, error) {
	if s.Config.Compliance.Enabled && password == "" {
		return nil, ErrComplianceNoPassword
	}
	if filename == "" || filepath.Base(filename) != filename {
		return nil, fmt.Errorf("backup: filename must be a name in the backup directory")
	}
	if err := s.ensureBackupDir(); err != nil {
		return nil, err
	}
	encrypted := password != ""
	if strings.HasSuffix(filename, ".enc") != encrypted {
		return nil, fmt.Errorf("backup: filename encryption suffix does not match the backup password")
	}
	manifest.SHA256 = contentChecksum(entries)
	manifest.Files = manifestFiles(entries)
	manifest.Version = ManifestVersion
	manifest.CreatedAt = now
	manifest.CreatedBy = createdBy
	manifest.AppVersion = version.Version()
	manifest.SourceDriver = config.NormalizeDatabaseDriver(s.DatabaseConfig.Type)
	if manifest.SourceDriver == "" {
		manifest.SourceDriver = database.DriverSQLite
	}
	manifest.Encrypted = encrypted
	manifest.Checksum = contentChecksum(entries)
	if encrypted {
		manifest.EncryptionMethod = EncryptionMethod
	}

	manifestJSON, err := marshalManifest(manifest)
	if err != nil {
		return nil, err
	}

	archive, err := buildArchive(entries, manifestJSON)
	if err != nil {
		return nil, err
	}

	final := archive
	if encrypted {
		final, err = encryptArchive(archive, password, manifest.BaseBackup)
		if err != nil {
			return nil, err
		}
	}

	dest := filepath.Join(s.Paths.Backup, filename)
	stagePattern := ".redxt-backup-*"
	if encrypted {
		stagePattern += ".enc"
	}
	staged, err := os.CreateTemp(s.Paths.Backup, stagePattern)
	if err != nil {
		return nil, fmt.Errorf("backup: stage %s: %w", filename, err)
	}
	stagedPath := staged.Name()
	if err := staged.Chmod(0o640); err != nil {
		_ = staged.Close()
		_ = os.Remove(stagedPath)
		return nil, fmt.Errorf("backup: set staged backup permissions: %w", err)
	}
	if _, err := staged.Write(final); err != nil {
		_ = staged.Close()
		_ = os.Remove(stagedPath)
		return nil, fmt.Errorf("backup: write staged %s: %w", filename, err)
	}
	if err := staged.Close(); err != nil {
		_ = os.Remove(stagedPath)
		return nil, fmt.Errorf("backup: close staged %s: %w", filename, err)
	}

	return &Result{
		Filename:  filename,
		Path:      stagedPath,
		SizeBytes: int64(len(final)),
		Checksum:  manifest.Checksum,
		Encrypted: encrypted,
		CreatedAt: now,
		destPath:  dest,
	}, nil
}

// createAndVerify runs create, then Verify, deleting the file and auditing
// backup.verification_failed on any check failure — never leaving a broken
// file behind and never deleting an existing valid backup as a side effect.
func (s *Service) createAndVerify(filename, password string, opts CollectOptions, createdBy, source string) (*Result, error) {
	res, err := s.create(filename, password, opts, createdBy)
	return s.verifyAndRecord(res, err, password, filename, createdBy, source)
}

func (s *Service) createAndVerifyEntries(filename, password string, entries []fileEntry, manifest Manifest, createdBy string, now time.Time) (*Result, error) {
	res, err := s.createEntries(filename, password, entries, manifest, createdBy, now)
	return s.verifyAndRecord(res, err, password, filename, createdBy, "")
}

func (s *Service) verifyAndRecord(res *Result, err error, password, filename, createdBy, source string) (*Result, error) {
	if err != nil {
		s.auditFromSource(EventFailed, LevelError, createdBy, map[string]any{"error": err.Error(), "filename": filename}, source)
		return nil, err
	}

	report, verr := s.verify(res.Path, password)
	if verr != nil {
		_ = os.Remove(res.Path)
		s.auditFromSource(EventVerificationFailed, LevelError, createdBy, map[string]any{
			"filename": res.Filename,
			"check":    report.FailedCheck,
		}, source)
		return nil, verr
	}
	if res.destPath != "" {
		if err := os.Rename(res.Path, res.destPath); err != nil {
			_ = os.Remove(res.Path)
			s.auditFromSource(EventFailed, LevelError, createdBy, map[string]any{"error": err.Error(), "filename": filename}, source)
			return nil, fmt.Errorf("backup: replace %s: %w", filename, err)
		}
		res.Path = res.destPath
	}

	if s.Recorder != nil {
		if err := s.Recorder.RecordBackup(BackupRecord{
			Filename:    res.Filename,
			Destination: "local",
			SizeBytes:   res.SizeBytes,
			Checksum:    res.Checksum,
			Encrypted:   res.Encrypted,
			Status:      "complete",
			CreatedAt:   res.CreatedAt,
		}); err != nil {
			s.logger().Warnf("backup: record backup row for %s: %v", res.Filename, err)
		}
	}

	s.auditFromSource(EventCreated, LevelInfo, createdBy, map[string]any{
		"filename":   res.Filename,
		"size_bytes": res.SizeBytes,
		"encrypted":  res.Encrypted,
		"verified":   true,
		"created_by": createdBy,
	}, source)
	return res, nil
}

func (s *Service) mostRecentFullPath() string {
	files, err := ScanDir(s.Paths.Backup, s.project())
	if err != nil {
		return ""
	}
	var newest File
	found := false
	for _, file := range files {
		if file.Class == classIncremental {
			continue
		}
		if !found || file.Date.After(newest.Date) {
			newest = file
			found = true
		}
	}
	if !found {
		return ""
	}
	return filepath.Join(s.Paths.Backup, newest.Name)
}

func incrementalEntries(current []fileEntry, baseFiles []ManifestFile) ([]fileEntry, []string, error) {
	currentFiles := make(map[string]ManifestFile, len(current))
	for _, file := range manifestFiles(current) {
		currentFiles[file.Path] = file
	}
	base := make(map[string]ManifestFile, len(baseFiles))
	for _, file := range baseFiles {
		base[file.Path] = file
	}
	changed := make([]fileEntry, 0)
	for _, entry := range current {
		file := currentFiles[entry.Name]
		previous, exists := base[entry.Name]
		if !exists || previous.Size != file.Size || previous.MTime != file.MTime || previous.SHA256 != file.SHA256 {
			changed = append(changed, entry)
		}
	}
	deleted := make([]string, 0)
	for path := range base {
		if _, exists := currentFiles[path]; !exists {
			deleted = append(deleted, path)
		}
	}
	sort.Strings(deleted)
	return changed, deleted, nil
}

// diskThreshold resolves server.backup.disk_threshold, defaulting to 90.
func (s *Service) diskThreshold() int {
	if s.Config.DiskThreshold <= 0 {
		return DefaultDiskThreshold
	}
	return s.Config.DiskThreshold
}

// mostRecentFullSize returns the size in bytes of the newest full or manual
// backup on disk, or 0 if none exists yet.
func (s *Service) mostRecentFullSize() int64 {
	files, err := ScanDir(s.Paths.Backup, s.project())
	if err != nil {
		return 0
	}
	var newest File
	var found bool
	for _, f := range files {
		if f.Class == classIncremental {
			continue
		}
		if !found || f.Date.After(newest.Date) {
			newest = f
			found = true
		}
	}
	if !found {
		return 0
	}
	return newest.Size
}

// checkDiskSpace implements AI.md PART 22 step 2: abort if free space is
// under 2x the most recent backup's size, or disk usage exceeds the
// configured threshold.
func (s *Service) checkDiskSpace(mostRecentSize int64) (ok bool, freeBytes uint64, usedPercent float64, err error) {
	usage := s.DiskUsage
	if usage == nil {
		usage = DiskUsage
	}
	total, free, err := usage(s.Paths.Backup)
	if err != nil {
		return true, 0, 0, err
	}
	if total == 0 {
		return true, free, 0, nil
	}
	usedPercent = 100 * (1 - float64(free)/float64(total))
	threshold := float64(s.diskThreshold())

	if free < uint64(2*mostRecentSize) {
		return false, free, usedPercent, nil
	}
	if usedPercent > threshold {
		return false, free, usedPercent, nil
	}
	return true, free, usedPercent, nil
}

// applyRetentionSweep scans the backup dir, deletes whatever
// SelectForDeletion selects, and audits backup.deleted per file plus one
// backup.retention_cleanup summary if anything was removed.
func (s *Service) applyRetentionSweep(actor, password, source string) ([]string, error) {
	s.retentionMu.RLock()
	retention := s.Retention
	s.retentionMu.RUnlock()
	total, _, err := DiskUsage(s.Paths.Backup)
	if err != nil {
		total = 0
	}

	files, err := ScanDir(s.Paths.Backup, s.project())
	if err != nil {
		return nil, err
	}

	capBytes, capEnabled, err := ParseSizeCap(retention.MaxTotalSize, total)
	if err != nil {
		s.logger().Warnf("backup: %v", err)
	}

	protected := s.incrementalBaseProtection(files, password)
	toDelete := SelectForDeletionProtected(files, retention, capBytes, capEnabled, protected)
	if len(toDelete) == 0 {
		s.warnIfSizeCapCannotBeMet(files, capBytes, capEnabled)
		return nil, nil
	}

	names := make([]string, 0, len(toDelete))
	for _, f := range toDelete {
		if err := os.Remove(f.Path); err != nil && !os.IsNotExist(err) {
			s.logger().Warnf("backup: delete %s: %v", f.Name, err)
			continue
		}
		names = append(names, f.Name)
		s.auditFromSource(EventDeleted, LevelInfo, actor, map[string]any{"filename": f.Name}, source)
	}

	remaining := len(files) - len(names)
	remainingFiles, scanErr := ScanDir(s.Paths.Backup, s.project())
	if scanErr == nil {
		s.warnIfSizeCapCannotBeMet(remainingFiles, capBytes, capEnabled)
	}
	s.auditFromSource(EventRetentionCleanup, LevelInfo, actor, map[string]any{
		"deleted":         names,
		"reason":          "retention_policy",
		"remaining_count": remaining,
	}, source)
	return names, nil
}

func (s *Service) warnIfSizeCapCannotBeMet(files []File, capBytes uint64, capEnabled bool) {
	if !capEnabled || capBytes == 0 {
		return
	}
	var total uint64
	for _, file := range files {
		total += uint64(file.Size)
	}
	if total > capBytes {
		s.logger().Warnf("backup: max_total_size remains exceeded because pruning the retained incremental base would break restore integrity")
	}
}

func (s *Service) incrementalBaseProtection(files []File, password string) map[string]bool {
	protected := make(map[string]bool)
	for _, file := range files {
		if file.Class != classIncremental {
			continue
		}
		if filepath.Ext(file.Name) == ".enc" {
			raw, err := os.ReadFile(file.Path)
			if err != nil {
				protectAllFullFiles(protected, files)
				continue
			}
			header, modern, err := parseEncryptionHeader(raw)
			if err != nil || !modern {
				protectAllFullFiles(protected, files)
				continue
			}
			if header.BaseBackup != "" {
				protected[header.BaseBackup] = true
			}
			continue
		}
		report, err := s.verify(file.Path, password)
		if err != nil {
			protectAllFullFiles(protected, files)
			continue
		}
		if report.Manifest.Type == "incremental" && report.Manifest.BaseBackup != "" {
			protected[report.Manifest.BaseBackup] = true
		}
	}
	return protected
}

func protectAllFullFiles(protected map[string]bool, files []File) {
	for _, candidate := range files {
		if candidate.Class != classIncremental {
			protected[candidate.Name] = true
		}
	}
}

func basePasswordCompatible(path, password string) (compatible, passwordChanged bool, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, false, err
	}
	if filepath.Ext(path) != ".enc" {
		return password == "", password != "", nil
	}
	header, modern, err := parseEncryptionHeader(raw)
	if err != nil || !modern {
		return false, false, fmt.Errorf("backup: unsupported or corrupt encryption header")
	}
	if !keyIDMatches(password, header) {
		return false, true, nil
	}
	return true, false, nil
}
