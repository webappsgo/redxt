package backup

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/redxt/src/database"

	// modernc.org/sqlite registers the "sqlite" database/sql driver used by
	// the database-integrity check below. redxt already depends on it via
	// src/database; blank-importing it here too keeps this package
	// independently buildable and testable.
	_ "modernc.org/sqlite"
)

// VerifyReport is the outcome of the AI.md PART 22 verification suite. Every
// check it lists is Fatal, so a non-nil error on Verify already means the
// backup is unusable; Report is returned alongside for logging which check
// passed how far.
type VerifyReport struct {
	// FailedCheck names the first check that failed, or "" if all passed.
	FailedCheck    string
	Manifest       Manifest
	SizeBytes      int64
	ExpandedSize   int64
	CompressedSize int64
	FileCount      int
}

// checkFail is a small helper so each verification step can return a
// consistently formatted, wrapped error.
func checkFail(check string, err error) error {
	return fmt.Errorf("%w: %s: %v", ErrVerificationFailed, check, err)
}

// Verify runs every check from AI.md PART 22's verification table against
// the backup file at path, in order: file exists, size > 0, decrypt test
// (if the name ends .enc), checksum valid, manifest readable, content
// extraction, database integrity. It returns as soon as one check fails.
//
// password is ignored for an unencrypted backup and required for one whose
// name ends in ".enc".
func Verify(path, password string) (VerifyReport, error) {
	return VerifyWithLimits(path, password, DefaultRestoreLimits())
}

// VerifyWithLimits verifies a backup under the configured restore limits.
func VerifyWithLimits(path, password string, limits RestoreLimits) (VerifyReport, error) {
	limits = limits.withDefaults()
	report := VerifyReport{FailedCheck: "file_exists"}

	info, err := os.Stat(path)
	if err != nil {
		return report, checkFail("file_exists", err)
	}
	report.FailedCheck = "size_nonzero"
	if info.Size() == 0 {
		return report, checkFail("size_nonzero", fmt.Errorf("backup file is empty"))
	}
	if info.Size() > limits.MaxArchiveSize {
		return report, checkFail("size_limit", fmt.Errorf("archive exceeds the %d byte limit", limits.MaxArchiveSize))
	}
	report.SizeBytes = info.Size()

	f, err := os.Open(path)
	if err != nil {
		return report, checkFail("file_exists", err)
	}
	readLimit := limits.MaxArchiveSize
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, readLimit))
	closeErr := f.Close()
	if readErr != nil {
		return report, checkFail("file_exists", readErr)
	}
	if closeErr != nil {
		return report, checkFail("file_exists", closeErr)
	}
	if int64(len(raw)) > limits.MaxArchiveSize {
		return report, checkFail("size_limit", fmt.Errorf("archive exceeds the %d byte limit", limits.MaxArchiveSize))
	}

	encrypted := strings.HasSuffix(path, ".enc")
	archive := raw
	var header encryptionHeader
	modernHeader := false
	report.FailedCheck = "decrypt_test"
	if encrypted {
		header, modernHeader, err = parseEncryptionHeader(raw)
		if err != nil {
			return report, checkFail("decrypt_test", err)
		}
		if password == "" {
			return report, checkFail("decrypt_test", ErrPasswordRequired)
		}
		archive, err = decryptArchive(raw, password)
		if err != nil {
			return report, checkFail("decrypt_test", err)
		}
	}
	if int64(len(archive)) > limits.MaxArchiveSize {
		return report, checkFail("size_limit", fmt.Errorf("decrypted archive exceeds the %d byte limit", limits.MaxArchiveSize))
	}

	report.FailedCheck = "content_extraction"
	tmpDir, err := projectTempDir()
	if err != nil {
		return report, checkFail("content_extraction", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	manifestJSON, entries, err := extractArchiveWithLimits(archive, tmpDir, limits)
	if err != nil {
		return report, checkFail("content_extraction", err)
	}
	report.ExpandedSize = int64(len(manifestJSON)) + archiveEntriesSize(entries)
	report.CompressedSize = int64(len(archive))
	report.FileCount = len(entries) + 1

	report.FailedCheck = "manifest_readable"
	if manifestJSON == nil {
		return report, checkFail("manifest_readable", fmt.Errorf("manifest.json missing from archive"))
	}
	manifest, err := parseManifest(manifestJSON)
	if err != nil {
		return report, checkFail("manifest_readable", err)
	}
	report.Manifest = manifest
	if manifest.Type != "" && manifest.Type != "full" && manifest.Type != "incremental" {
		return report, checkFail("manifest_readable", fmt.Errorf("unsupported backup type %q", manifest.Type))
	}
	if manifest.Type != "" && manifest.SnapshotAt.IsZero() {
		return report, checkFail("manifest_readable", fmt.Errorf("snapshot_at is required for %s backups", manifest.Type))
	}
	if modernHeader && header.BaseBackup != manifest.BaseBackup {
		return report, checkFail("manifest_readable", fmt.Errorf("encryption header base does not match manifest base"))
	}
	if modernHeader && manifest.Type != "incremental" && header.BaseBackup != "" {
		return report, checkFail("manifest_readable", fmt.Errorf("full backup header contains an incremental base"))
	}

	report.FailedCheck = "checksum_valid"
	gotChecksum := contentChecksum(entries)
	if gotChecksum != manifest.Checksum {
		return report, checkFail("checksum_valid", fmt.Errorf("computed %s, manifest says %s", gotChecksum, manifest.Checksum))
	}
	if manifest.SHA256 != "" && gotChecksum != manifest.SHA256 {
		return report, checkFail("checksum_valid", fmt.Errorf("computed %s, manifest sha256 says %s", gotChecksum, manifest.SHA256))
	}
	if len(manifest.Files) > 0 {
		if err := verifyManifestFiles(entries, manifest.Files); err != nil {
			return report, checkFail("checksum_valid", err)
		}
	}
	if hasEntry(entries, appSecretsFile) {
		for _, entry := range entries {
			if entry.Name == appSecretsFile {
				if _, err := validateAppSecrets(entry.Data); err != nil {
					return report, checkFail("app_secrets", err)
				}
				break
			}
		}
	}
	if manifest.Type == "incremental" {
		report.FailedCheck = "incremental_base"
		baseReport, err := verifyIncrementalBase(path, password, manifest, limits)
		if err != nil {
			return report, checkFail("incremental_base", err)
		}
		report.FailedCheck = "size_limit"
		if err := enforceCombinedRestoreLimits(report.ExpandedSize+baseReport.ExpandedSize, report.FileCount+baseReport.FileCount, report.SizeBytes+baseReport.SizeBytes, limits); err != nil {
			return report, checkFail("size_limit", err)
		}
	}

	report.FailedCheck = "database_integrity"
	for _, name := range []string{database.ServerDBFile, database.UsersDBFile} {
		if !hasEntry(entries, name) {
			continue
		}
		if err := checkSQLiteIntegrity(filepath.Join(tmpDir, name)); err != nil {
			return report, checkFail("database_integrity", fmt.Errorf("%s: %w", name, err))
		}
	}

	report.FailedCheck = ""
	return report, nil
}

func verifyIncrementalBase(path, password string, manifest Manifest, limits RestoreLimits) (VerifyReport, error) {
	if manifest.BaseBackup == "" || filepath.Base(manifest.BaseBackup) != manifest.BaseBackup {
		return VerifyReport{}, fmt.Errorf("incremental base_backup must be a file name in the backup directory")
	}
	if manifest.BaseSHA256 == "" {
		return VerifyReport{}, fmt.Errorf("incremental base_sha256 is required")
	}
	basePath := filepath.Join(filepath.Dir(path), manifest.BaseBackup)
	baseInfo, err := os.Stat(basePath)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("base file %q is unavailable: %w", manifest.BaseBackup, err)
	}
	if baseInfo.Size() > limits.MaxArchiveSize {
		return VerifyReport{}, fmt.Errorf("base file %q exceeds the archive size limit", manifest.BaseBackup)
	}
	baseBytes, _, err := readBoundedArchive(basePath, limits.MaxArchiveSize)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("base file %q is unavailable: %w", manifest.BaseBackup, err)
	}
	digest := sha256.Sum256(baseBytes)
	if got := hex.EncodeToString(digest[:]); got != manifest.BaseSHA256 {
		return VerifyReport{}, fmt.Errorf("base file %q sha256 mismatch", manifest.BaseBackup)
	}
	baseReport, err := VerifyWithLimits(basePath, password, limits)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("base file %q failed verification: %w", manifest.BaseBackup, err)
	}
	if baseReport.Manifest.Type == "incremental" {
		return VerifyReport{}, fmt.Errorf("incremental base %q is not a full backup", manifest.BaseBackup)
	}
	return baseReport, nil
}

func readBoundedArchive(path string, maxSize int64) ([]byte, os.FileInfo, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	info, statErr := file.Stat()
	if statErr != nil {
		_ = file.Close()
		return nil, nil, statErr
	}
	if info.Size() > maxSize {
		_ = file.Close()
		return nil, info, fmt.Errorf("archive exceeds the %d byte limit", maxSize)
	}
	readLimit := maxSize
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, readErr := io.ReadAll(io.LimitReader(file, readLimit))
	closeErr := file.Close()
	if readErr != nil {
		return nil, info, readErr
	}
	if closeErr != nil {
		return nil, info, closeErr
	}
	if int64(len(data)) > maxSize {
		return nil, info, fmt.Errorf("archive exceeds the %d byte limit", maxSize)
	}
	return data, info, nil
}

func verifyManifestFiles(entries []fileEntry, files []ManifestFile) error {
	actual := make(map[string]ManifestFile, len(entries))
	for _, file := range manifestFiles(entries) {
		actual[file.Path] = file
	}
	if len(actual) != len(files) {
		return fmt.Errorf("manifest lists %d files, archive contains %d", len(files), len(actual))
	}
	seen := make(map[string]struct{}, len(files))
	for _, expected := range files {
		if _, ok := seen[expected.Path]; ok {
			return fmt.Errorf("manifest lists file %q more than once", expected.Path)
		}
		seen[expected.Path] = struct{}{}
		got, ok := actual[expected.Path]
		if !ok {
			return fmt.Errorf("manifest file %q is missing from archive", expected.Path)
		}
		if got.Size != expected.Size || got.MTime != expected.MTime || got.SHA256 != expected.SHA256 {
			return fmt.Errorf("manifest file metadata mismatch for %q: got size=%d mtime=%d sha256=%s, want size=%d mtime=%d sha256=%s", expected.Path, got.Size, got.MTime, got.SHA256, expected.Size, expected.MTime, expected.SHA256)
		}
	}
	return nil
}

func hasEntry(entries []fileEntry, name string) bool {
	for _, e := range entries {
		if e.Name == name {
			return true
		}
	}
	return false
}

// checkSQLiteIntegrity opens path with the pure-Go sqlite driver and runs
// PRAGMA integrity_check, the "Database integrity" Fatal check from AI.md
// PART 22's verification table.
func checkSQLiteIntegrity(path string) error {
	db, err := sql.Open(database.DriverSQLite, path)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer func() { _ = db.Close() }()

	row := db.QueryRow("PRAGMA integrity_check")
	var result string
	if err := row.Scan(&result); err != nil {
		return fmt.Errorf("integrity_check query: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("integrity_check reported %q", result)
	}
	return nil
}
