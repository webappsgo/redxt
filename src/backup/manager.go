package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

var ErrBackupBaseInUse = errors.New("backup: file is the base of a retained incremental")

// BackupFile describes one recognized archive in the configured backup directory.
type BackupFile struct {
	Filename  string    `json:"filename"`
	SizeBytes int64     `json:"size_bytes"`
	CreatedAt time.Time `json:"created_at"`
	Encrypted bool      `json:"encrypted"`
}

// BackupTestResult pairs a verified archive with its individual outcome.
type BackupTestResult struct {
	Filename string
	Report   VerifyReport
	Err      error
}

// List returns this project's backup files, newest first.
func (s *Service) List() ([]BackupFile, error) {
	files, err := ScanDir(s.Paths.Backup, s.project())
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].Date.Equal(files[j].Date) {
			return files[i].Name > files[j].Name
		}
		return files[i].Date.After(files[j].Date)
	})
	result := make([]BackupFile, 0, len(files))
	for _, file := range files {
		result = append(result, BackupFile{
			Filename:  file.Name,
			SizeBytes: file.Size,
			CreatedAt: file.Date,
			Encrypted: hasEncryptedSuffix(file.Name),
		})
	}
	return result, nil
}

// Test verifies one named archive, including the base of an incremental.
func (s *Service) Test(filename, password string) (VerifyReport, error) {
	path, err := s.backupPath(filename)
	if err != nil {
		return VerifyReport{}, err
	}
	return s.verify(path, password)
}

// TestDefault verifies the newest full archive and every present fixed-name
// incremental, whose verification also checks its full base.
func (s *Service) TestDefault(password string) ([]BackupTestResult, error) {
	selected, err := s.defaultTestFiles()
	if err != nil {
		return nil, err
	}
	results := make([]BackupTestResult, 0, len(selected))
	for _, file := range selected {
		report, verifyErr := s.verify(file.Path, password)
		results = append(results, BackupTestResult{Filename: file.Name, Report: report, Err: verifyErr})
	}
	return results, nil
}

// DefaultTestFilenames lists the archives TestDefault will verify.
func (s *Service) DefaultTestFilenames() ([]string, error) {
	files, err := s.defaultTestFiles()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(files))
	for _, file := range files {
		names = append(names, file.Name)
	}
	return names, nil
}

func (s *Service) defaultTestFiles() ([]File, error) {
	files, err := ScanDir(s.Paths.Backup, s.project())
	if err != nil {
		return nil, err
	}
	var newestFull *File
	var incrementals []File
	for index := range files {
		file := &files[index]
		if file.Class == classIncremental {
			incrementals = append(incrementals, *file)
			continue
		}
		if newestFull == nil || file.Date.After(newestFull.Date) || (file.Date.Equal(newestFull.Date) && file.ModTime.After(newestFull.ModTime)) {
			newestFull = file
		}
	}
	if newestFull == nil {
		return nil, ErrBackupNotFound
	}
	sort.Slice(incrementals, func(i, j int) bool { return incrementals[i].Name < incrementals[j].Name })
	selected := make([]File, 0, 1+len(incrementals))
	selected = append(selected, *newestFull)
	selected = append(selected, incrementals...)
	return selected, nil
}

// RestoreNamed restores a backup selected from this project's backup
// directory. Resolving the name here prevents callers from restoring an
// arbitrary filesystem path.
func (s *Service) RestoreNamed(filename, password, scheduledBackupPassword, actor, source string, auth RestoreAuthContext) (*RestoreResult, error) {
	path, err := s.backupPath(filename)
	if err != nil {
		return nil, err
	}
	return s.Restore(RestoreOptions{
		BackupPath: path, Password: password, ScheduledBackupPassword: scheduledBackupPassword,
		Auth: auth, RestoredBy: actor, AuditSource: source,
	})
}

// Open returns a verified-name archive for streaming to an authenticated
// operator. The file is opened only after the backup directory scan confirms
// that the name belongs to this project.
func (s *Service) Open(filename string) (*os.File, BackupFile, error) {
	path, err := s.backupPath(filename)
	if err != nil {
		return nil, BackupFile{}, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, BackupFile{}, fmt.Errorf("backup: open %s: %w", filename, err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, BackupFile{}, fmt.Errorf("backup: stat %s: %w", filename, err)
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, BackupFile{}, ErrBackupNotFound
	}
	return file, BackupFile{Filename: filename, SizeBytes: info.Size(), CreatedAt: info.ModTime(), Encrypted: hasEncryptedSuffix(filename)}, nil
}

// Delete removes one recognized archive unless a retained incremental needs
// it as its restore base. The filename is resolved only among direct children
// classified as this project's backups, never joined from untrusted input.
func (s *Service) Delete(filename, actor string) error {
	_, err := s.DeleteWithDetails(filename, actor)
	return err
}

// DeleteWithDetails removes one recognized archive and reports retained
// incrementals that prevent deleting a required full-backup base.
func (s *Service) DeleteWithDetails(filename, actor string) ([]string, error) {
	return s.DeleteWithDetailsSource(filename, actor, "")
}

// DeleteWithDetailsSource records the transport that initiated deletion.
func (s *Service) DeleteWithDetailsSource(filename, actor, source string) ([]string, error) {
	files, err := ScanDir(s.Paths.Backup, s.project())
	if err != nil {
		return nil, err
	}
	var target *File
	for index := range files {
		if files[index].Name == filename {
			target = &files[index]
			break
		}
	}
	if target == nil {
		return nil, ErrBackupNotFound
	}
	if s.incrementalBaseProtection(files, "")[target.Name] {
		dependents := s.dependentIncrementals(files, target.Name)
		s.auditFromSource(EventDeleteRejected, LevelWarn, actorOr(actor), map[string]any{
			"filename": target.Name, "dependent_incrementals": dependents,
			"actor": actorOr(actor), "reason": "retained incremental backup depends on this base",
		}, source)
		return dependents, ErrBackupBaseInUse
	}
	if err := os.Remove(target.Path); err != nil {
		return nil, fmt.Errorf("backup: delete %s: %w", target.Name, err)
	}
	s.auditFromSource(EventDeleted, LevelInfo, actorOr(actor), map[string]any{
		"filename": target.Name, "deleted_by": actorOr(actor),
	}, source)
	return nil, nil
}

func (s *Service) dependentIncrementals(files []File, base string) []string {
	dependents := make([]string, 0)
	for _, file := range files {
		if file.Class != classIncremental {
			continue
		}
		if filepath.Ext(file.Name) == ".enc" {
			raw, err := os.ReadFile(file.Path)
			if err == nil {
				header, modern, parseErr := parseEncryptionHeader(raw)
				if parseErr == nil && modern && header.BaseBackup != "" {
					if header.BaseBackup == base {
						dependents = append(dependents, file.Name)
					}
					continue
				}
			}
			dependents = append(dependents, file.Name)
			continue
		}
		report, err := s.verify(file.Path, "")
		if err != nil || report.Manifest.Type != "incremental" || report.Manifest.BaseBackup == "" {
			dependents = append(dependents, file.Name)
			continue
		}
		if report.Manifest.BaseBackup == base {
			dependents = append(dependents, file.Name)
		}
	}
	sort.Strings(dependents)
	return dependents
}

func (s *Service) backupPath(filename string) (string, error) {
	files, err := ScanDir(s.Paths.Backup, s.project())
	if err != nil {
		return "", err
	}
	for _, file := range files {
		if file.Name == filename {
			return file.Path, nil
		}
	}
	return "", ErrBackupNotFound
}

func hasEncryptedSuffix(filename string) bool {
	return len(filename) >= len(".tar.gz.enc") && filename[len(filename)-len(".tar.gz.enc"):] == ".tar.gz.enc"
}
