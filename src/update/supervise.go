package update

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"time"
)

var manualUpdateReadinessTimeout = 90 * time.Second

func superviseManualUpdate(dataDir, binaryPath, attemptedVersion, serviceName string, auditFns ...func(ManualUpdateAuditEvent)) error {
	return superviseManualUpdateUsing(dataDir, binaryPath, attemptedVersion, serviceName,
		manualUpdateReadinessTimeout, stopService, restartService, auditFns...)
}

func superviseManualUpdateUsing(dataDir, binaryPath, attemptedVersion, serviceName string, readinessTimeout time.Duration, stop, restart func(string) error, auditFns ...func(ManualUpdateAuditEvent)) error {
	var audit func(ManualUpdateAuditEvent)
	if len(auditFns) != 0 {
		audit = auditFns[0]
	}
	recordAudit := func(event, previousVersion, failureStage, reason string) {
		if audit != nil {
			audit(ManualUpdateAuditEvent{Event: event, PreviousVersion: previousVersion, AttemptedVersion: attemptedVersion, FailureStage: failureStage, Reason: reason})
		}
	}
	currentPath, err := filepath.EvalSymlinks(binaryPath)
	if err != nil {
		return fmt.Errorf("update: resolve installed binary after restart: %w", err)
	}
	record, err := ReadPendingUpdate(currentPath)
	if err != nil {
		return err
	}
	if record == nil || record.AttemptedVersion != attemptedVersion {
		return errors.New("update: pending update record does not match the attempted release")
	}
	ctx, cancel := context.WithTimeout(context.Background(), readinessTimeout)
	defer cancel()
	ready, err := waitForReadyMarker(ctx, dataDir, attemptedVersion)
	if err != nil {
		recordAudit("update.rollback_failed", record.PreviousVersion, "readiness", "ready_marker_read_failed")
		return err
	}
	if ready {
		if err := finalizePendingUpdate(currentPath, dataDir, *record); err != nil {
			recordAudit("update.rollback_failed", record.PreviousVersion, "finalization", "finalization_failed")
			return fmt.Errorf("update: finalize ready release: %w", err)
		}
		recordAudit("update.installed", record.PreviousVersion, "", "")
		return nil
	}
	recordAudit("update.rollback_started", record.PreviousVersion, "readiness", "candidate_did_not_reach_readiness")
	if err := stop(serviceName); err != nil {
		recordAudit("update.rollback_failed", record.PreviousVersion, "stop", "candidate_service_did_not_stop")
		return fmt.Errorf("update: stop unhealthy candidate for rollback: %w", err)
	}
	if err := rollbackPendingUpdate(currentPath, dataDir, *record); err != nil {
		recordAudit("update.rollback_failed", record.PreviousVersion, "restore", "previous_binary_restore_failed")
		return fmt.Errorf("update: roll back unhealthy candidate: %w", err)
	}
	windowsService := runtime.GOOS == "windows" && isWindowsServiceInstall(currentPath)
	var noticeErr error
	if windowsService {
		noticeErr = WriteRollbackNotice(dataDir, RollbackNotice{
			PreviousVersion: record.PreviousVersion, AttemptedVersion: record.AttemptedVersion,
			FailureStage: "readiness", Reason: "candidate_did_not_reach_readiness",
		})
	}
	return finishManualRollback(attemptedVersion, record.PreviousVersion, windowsService, noticeErr,
		func() error { return restart(serviceName) }, recordAudit)
}

func finishManualRollback(attemptedVersion, previousVersion string, windowsService bool, noticeErr error, restart func() error, recordAudit func(string, string, string, string)) error {
	var noticeFailure error
	if noticeErr != nil {
		recordAudit("update.rollback_failed", previousVersion, "notification", "rollback_notice_write_failed")
		noticeFailure = fmt.Errorf("update: write rollback notification: %w", noticeErr)
	}
	if err := restart(); err != nil {
		recordAudit("update.rollback_failed", previousVersion, "restart", "previous_service_restart_failed")
		return errors.Join(noticeFailure, fmt.Errorf("update: restart previous release after rollback: %w", err))
	}
	if windowsService {
		recordAudit("update.rollback_completed", previousVersion, "readiness", "candidate_did_not_reach_readiness")
	} else {
		recordAudit("update.rolled_back", previousVersion, "readiness", "candidate_did_not_reach_readiness")
	}
	rollbackFailure := fmt.Errorf("update: release %s did not reach readiness and was rolled back", attemptedVersion)
	return errors.Join(noticeFailure, rollbackFailure)
}

func waitForReadyMarker(ctx context.Context, dataDir, attemptedVersion string) (bool, error) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		ready, err := HasReadyMarker(dataDir, attemptedVersion)
		if err != nil || ready {
			return ready, err
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return false, nil
			}
			return false, ctx.Err()
		case <-ticker.C:
		}
	}
}
