package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// AttemptEnvVar is passed only to the candidate process by the updater.
const AttemptEnvVar = "REDXT_UPDATE_ATTEMPT"

var updateVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)

// ErrRestartRequired means startup restored the previous binary and the
// supervisor should start it in a fresh process.
var ErrRestartRequired = errors.New("update: previous binary restored; restart required")

// PendingUpdate records the verified replacement that must reach readiness
// before its previous binary can be discarded.
type PendingUpdate struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	Attempt          string `json:"attempt"`
	InstallPath      string `json:"install_path"`
}

// RollbackNotice contains only the fields needed for the one-shot admin
// notification after an elevated updater restores the previous release.
type RollbackNotice struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	FailureStage     string `json:"failure_stage"`
	Reason           string `json:"reason"`
}

// PendingUpdatePath returns the protected record path beside the installed
// executable.
func PendingUpdatePath(currentPath string) string {
	return currentPath + ".update-pending.json"
}

// PreviousBinaryPath returns the sibling backup retained while an update is
// pending.
func PreviousBinaryPath(currentPath string) string {
	return currentPath + ".previous"
}

// UpdateMarkerPath returns the data-directory path for a version marker.
func UpdateMarkerPath(dataDir, version, suffix string) (string, error) {
	if !validUpdateVersion(version) {
		return "", errors.New("update: invalid version marker name")
	}
	switch suffix {
	case "attempt", "attempt.consumed", "ready", "rolled_back", "rolled_back.processing":
	default:
		return "", errors.New("update: invalid marker type")
	}
	return filepath.Join(dataDir, "update", version+"."+suffix), nil
}

// WriteRollbackNotice atomically writes a one-shot update failure record in
// the data directory for the restarted service to notify administrators.
func WriteRollbackNotice(dataDir string, notice RollbackNotice) error {
	if !validUpdateVersion(notice.PreviousVersion) || !validUpdateVersion(notice.AttemptedVersion) || !validRollbackStage(notice.FailureStage) || !validRollbackReason(notice.Reason) {
		return errors.New("update: invalid rollback notice")
	}
	path, err := UpdateMarkerPath(dataDir, notice.AttemptedVersion, "rolled_back")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("update: create rollback notice directory: %w", err)
	}
	data, err := json.Marshal(notice)
	if err != nil {
		return err
	}
	if err := writePrivateAtomicBytesNoReplace(path, append(data, '\n')); err != nil {
		return fmt.Errorf("update: write rollback notice: %w", err)
	}
	if err := setAttemptMarkerOwner(path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("update: set rollback notice owner: %w", err)
	}
	return nil
}

// WriteRollbackNoticeForOwner writes a rollback notice owned by the service
// account so the restarted unprivileged process can claim and remove it.
func WriteRollbackNoticeForOwner(dataDir string, notice RollbackNotice, uid, gid int) error {
	if uid < 0 || gid < 0 {
		return errors.New("update: invalid rollback notice owner")
	}
	if err := WriteRollbackNotice(dataDir, notice); err != nil {
		return err
	}
	path, err := UpdateMarkerPath(dataDir, notice.AttemptedVersion, "rolled_back")
	if err != nil {
		return err
	}
	if err := setRollbackNoticeOwner(path, uid, gid); err != nil {
		removeErr := os.Remove(path)
		return fmt.Errorf("update: set rollback notice owner: %w", errors.Join(err, removeErr))
	}
	return nil
}

// ClaimRollbackNotice atomically claims the next pending notification so only
// one startup process delivers it.
func ClaimRollbackNotice(dataDir string) (*RollbackNotice, error) {
	dir := filepath.Join(dataDir, "update")
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("update: list rollback notices: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".rolled_back") {
			continue
		}
		version := strings.TrimSuffix(name, ".rolled_back")
		if !validUpdateVersion(version) {
			continue
		}
		path, _ := UpdateMarkerPath(dataDir, version, "rolled_back")
		processing, _ := UpdateMarkerPath(dataDir, version, "rolled_back.processing")
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("update: inspect rollback notice: %w", err)
		}
		if !privateUpdateStateFile(path, info) || !ownedUpdateStateFile(path) {
			return nil, errors.New("update: rollback notice is not a private regular file")
		}
		if err := os.Rename(path, processing); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("update: claim rollback notice: %w", err)
		}
		data, err := os.ReadFile(processing)
		if err != nil {
			_ = os.Rename(processing, path)
			return nil, fmt.Errorf("update: read rollback notice: %w", err)
		}
		var notice RollbackNotice
		decoder := json.NewDecoder(strings.NewReader(string(data)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&notice); err != nil || notice.AttemptedVersion != version || !validUpdateVersion(notice.PreviousVersion) || !validRollbackStage(notice.FailureStage) || !validRollbackReason(notice.Reason) {
			_ = os.Rename(processing, path)
			return nil, errors.New("update: rollback notice is invalid")
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			_ = os.Rename(processing, path)
			return nil, errors.New("update: rollback notice has trailing data")
		}
		return &notice, nil
	}
	return nil, nil
}

func validRollbackStage(stage string) bool {
	switch stage {
	case "readiness", "stop", "restore", "restart", "notification", "finalization":
		return true
	default:
		return false
	}
}

func validRollbackReason(reason string) bool {
	switch reason {
	case "candidate_did_not_reach_readiness", "ready_marker_read_failed", "finalization_failed", "candidate_service_did_not_stop", "previous_binary_restore_failed", "rollback_notice_write_failed", "previous_service_restart_failed":
		return true
	default:
		return false
	}
}

// CompleteRollbackNotice removes a notice after delivery has been attempted.
func CompleteRollbackNotice(dataDir, attemptedVersion string) error {
	path, err := UpdateMarkerPath(dataDir, attemptedVersion, "rolled_back.processing")
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("update: remove delivered rollback notice: %w", err)
	}
	return nil
}

// WritePendingUpdate atomically creates a private pending record. An existing
// record is preserved and causes an error so an unresolved update is never
// silently overwritten.
func WritePendingUpdate(currentPath string, record PendingUpdate) error {
	installPath, err := filepath.Abs(currentPath)
	if err != nil {
		return fmt.Errorf("update: resolve install path: %w", err)
	}
	if !validUpdateVersion(record.PreviousVersion) || !validUpdateVersion(record.AttemptedVersion) || record.Attempt != record.AttemptedVersion {
		return errors.New("update: invalid pending update versions")
	}
	record.InstallPath = installPath
	return writePrivateAtomicNoReplace(PendingUpdatePath(installPath), record)
}

// ReadPendingUpdate reads and validates the pending record for currentPath.
// The record is never trusted to select a different executable path.
func ReadPendingUpdate(currentPath string) (*PendingUpdate, error) {
	installPath, err := filepath.Abs(currentPath)
	if err != nil {
		return nil, fmt.Errorf("update: resolve install path: %w", err)
	}
	path := PendingUpdatePath(installPath)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("update: inspect pending record: %w", err)
	}
	if !privateUpdateStateFile(path, info) {
		return nil, errors.New("update: pending record is not a private regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("update: open pending record: %w", err)
	}
	defer func() { _ = file.Close() }()
	var record PendingUpdate
	decoder := json.NewDecoder(io.LimitReader(file, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return nil, errors.New("update: pending record is invalid")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("update: pending record has trailing data")
	}
	if !validUpdateVersion(record.PreviousVersion) || !validUpdateVersion(record.AttemptedVersion) || record.Attempt != record.AttemptedVersion || record.InstallPath != installPath {
		return nil, errors.New("update: pending record does not match the installed binary")
	}
	return &record, nil
}

// WriteAttemptMarker creates the Windows SCM handoff marker in the service
// writable update directory. Its content is only the attempted version.
func WriteAttemptMarker(dataDir, version string) error {
	path, err := UpdateMarkerPath(dataDir, version, "attempt")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("update: create marker directory: %w", err)
	}
	if err := writePrivateAtomicBytesNoReplace(path, []byte(version+"\n")); err != nil {
		return fmt.Errorf("update: write attempt marker: %w", err)
	}
	if err := setAttemptMarkerOwner(path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("update: set attempt marker owner: %w", err)
	}
	return nil
}

// ConsumeAttemptMarker atomically renames the Windows handoff marker. Only
// the process that completes this rename may treat itself as the update
// attempt; a consumed marker cannot be replayed.
func ConsumeAttemptMarker(dataDir, version string) (bool, error) {
	path, err := UpdateMarkerPath(dataDir, version, "attempt")
	if err != nil {
		return false, err
	}
	consumed, err := UpdateMarkerPath(dataDir, version, "attempt.consumed")
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("update: inspect attempt marker: %w", err)
	}
	if err := validateAttemptMarkerFile(path, info, ownedUpdateStateFile); err != nil {
		return false, err
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("update: read attempt marker: %w", err)
	}
	if strings.TrimSpace(string(content)) != version {
		return false, errors.New("update: attempt marker version mismatch")
	}
	if _, err := os.Lstat(consumed); err == nil {
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("update: inspect consumed marker: %w", err)
	}
	if err := os.Rename(path, consumed); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("update: consume attempt marker: %w", err)
	}
	return true, nil
}

func validateAttemptMarkerFile(path string, info os.FileInfo, owned func(string) bool) error {
	if !privateUpdateStateFile(path, info) || owned == nil || !owned(path) {
		return errors.New("update: attempt marker is not a private regular file owned by this install")
	}
	return nil
}

func hasValidConsumedAttemptMarker(dataDir, version string) (bool, error) {
	path, err := UpdateMarkerPath(dataDir, version, "attempt.consumed")
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("update: inspect consumed attempt marker: %w", err)
	}
	if err := validateAttemptMarkerFile(path, info, ownedUpdateStateFile); err != nil {
		return false, fmt.Errorf("update: consumed attempt marker is invalid: %w", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("update: read consumed attempt marker: %w", err)
	}
	if strings.TrimSpace(string(content)) != version {
		return false, errors.New("update: consumed attempt marker version mismatch")
	}
	return true, nil
}

// WriteReadyMarker atomically writes the candidate's readiness signal.
func WriteReadyMarker(dataDir, version string) error {
	path, err := UpdateMarkerPath(dataDir, version, "ready")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("update: create readiness directory: %w", err)
	}
	if err := writePrivateAtomicBytes(path, []byte(version+"\n")); err != nil {
		return fmt.Errorf("update: write readiness marker: %w", err)
	}
	return nil
}

// HasReadyMarker reports whether the candidate wrote its matching readiness
// signal.
func HasReadyMarker(dataDir, version string) (bool, error) {
	path, err := UpdateMarkerPath(dataDir, version, "ready")
	if err != nil {
		return false, err
	}
	content, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("update: read readiness marker: %w", err)
	}
	return strings.TrimSpace(string(content)) == version, nil
}

// RemoveUpdateMarkers removes only the known attempt, consumed, and ready
// markers for one validated version.
func RemoveUpdateMarkers(dataDir, version string) error {
	for _, suffix := range []string{"attempt", "attempt.consumed", "ready"} {
		path, err := UpdateMarkerPath(dataDir, version, suffix)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("update: remove %s marker: %w", suffix, err)
		}
	}
	return nil
}

// PendingStartupResult describes the pending update decision made at startup.
type PendingStartupResult struct {
	Candidate        bool
	Finalized        bool
	RolledBack       bool
	PreviousVersion  string
	AttemptedVersion string
}

// ProcessPendingUpdate applies the startup half of the pending-update
// protocol. It returns candidate=true only for the one process that carries
// the internal attempt environment marker or consumes the Windows marker.
// An elevated later startup finalizes a ready candidate or restores the
// previous binary when the attempt was consumed without readiness.
func ProcessPendingUpdate(currentPath, dataDir, currentVersion string, elevated bool) (PendingStartupResult, error) {
	record, err := ReadPendingUpdate(currentPath)
	if err != nil || record == nil {
		return PendingStartupResult{}, err
	}
	result := PendingStartupResult{PreviousVersion: record.PreviousVersion, AttemptedVersion: record.AttemptedVersion}
	ownerRecovery := !elevated && userOwnsInstall(currentPath)
	canRecover := elevated || ownerRecovery
	if normalizeUpdateVersion(currentVersion) == normalizeUpdateVersion(record.PreviousVersion) && normalizeUpdateVersion(currentVersion) != normalizeUpdateVersion(record.AttemptedVersion) {
		if !canRecover {
			return result, errors.New("update: incomplete update preparation requires install owner recovery")
		}
		if err := RemoveUpdateMarkers(dataDir, record.Attempt); err != nil {
			return result, err
		}
		if err := os.Remove(PendingUpdatePath(currentPath)); err != nil {
			return result, fmt.Errorf("update: remove incomplete pending record: %w", err)
		}
		return PendingStartupResult{}, nil
	}
	if normalizeUpdateVersion(currentVersion) != normalizeUpdateVersion(record.AttemptedVersion) {
		return result, errors.New("update: running version does not match the pending candidate")
	}
	ready, err := HasReadyMarker(dataDir, record.AttemptedVersion)
	if err != nil {
		return result, err
	}
	if ready {
		if canRecover {
			if err := finalizePendingUpdate(currentPath, dataDir, *record); err != nil {
				return result, err
			}
			result.Finalized = true
		}
		return result, nil
	}
	if os.Getenv(AttemptEnvVar) == record.Attempt {
		result.Candidate = true
		return result, nil
	}
	consumed, err := ConsumeAttemptMarker(dataDir, record.Attempt)
	if err != nil {
		return result, err
	}
	if consumed {
		result.Candidate = true
		return result, nil
	}
	consumed, err = hasValidConsumedAttemptMarker(dataDir, record.Attempt)
	if err != nil {
		return result, err
	}
	if !canRecover {
		return result, errors.New("update: pending candidate requires elevated recovery")
	}
	if ownerRecovery && !consumed {
		return result, errors.New("update: per-user pending candidate has no consumed attempt marker")
	}
	if err := rollbackPendingUpdate(currentPath, dataDir, *record); err != nil {
		return result, err
	}
	result.RolledBack = true
	return result, nil
}

// RollbackPendingUpdate restores the previous binary after a failed candidate
// re-exec. It leaves pending state intact if restoration cannot be completed.
func RollbackPendingUpdate(currentPath, dataDir string) error {
	record, err := ReadPendingUpdate(currentPath)
	if err != nil {
		return err
	}
	if record == nil {
		return errors.New("update: no pending update to restore")
	}
	return rollbackPendingUpdate(currentPath, dataDir, *record)
}

func finalizePendingUpdate(currentPath, dataDir string, record PendingUpdate) error {
	previous := PreviousBinaryPath(currentPath)
	info, err := os.Lstat(previous)
	if err != nil {
		return fmt.Errorf("update: pending previous binary is unavailable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("update: pending previous binary is not a regular file")
	}
	if err := RemoveUpdateMarkers(dataDir, record.Attempt); err != nil {
		return err
	}
	if err := os.Remove(previous); err != nil {
		return fmt.Errorf("update: remove finalized previous binary: %w", err)
	}
	if err := os.Remove(PendingUpdatePath(currentPath)); err != nil {
		return fmt.Errorf("update: remove finalized pending record: %w", err)
	}
	return nil
}

func rollbackPendingUpdate(currentPath, dataDir string, record PendingUpdate) error {
	previous := PreviousBinaryPath(currentPath)
	info, err := os.Lstat(previous)
	if err != nil {
		return fmt.Errorf("update: rollback previous binary is unavailable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("update: rollback previous binary is not a regular file")
	}
	if err := rollbackBinary(currentPath, previous); err != nil {
		return err
	}
	if err := RemoveUpdateMarkers(dataDir, record.Attempt); err != nil {
		return err
	}
	if err := os.Remove(PendingUpdatePath(currentPath)); err != nil {
		return fmt.Errorf("update: remove rolled-back pending record: %w", err)
	}
	return nil
}

func validUpdateVersion(version string) bool {
	return updateVersionPattern.MatchString(version) && version != "." && version != ".."
}

func normalizeUpdateVersion(version string) string {
	return strings.TrimPrefix(version, "v")
}

func writePrivateAtomicNoReplace(path string, value any) error {
	if _, err := os.Lstat(path); err == nil {
		return os.ErrExist
	} else if !os.IsNotExist(err) {
		return err
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writePrivateAtomicBytes(path, append(data, '\n'))
}

func writePrivateAtomicBytesNoReplace(path string, data []byte) error {
	if _, err := os.Lstat(path); err == nil {
		return os.ErrExist
	} else if !os.IsNotExist(err) {
		return err
	}
	return writePrivateAtomicBytes(path, data)
}

func writePrivateAtomicBytes(path string, data []byte) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".update-state-*")
	if err != nil {
		return err
	}
	tmpPath := file.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return nil
}
