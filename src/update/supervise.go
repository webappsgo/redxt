package update

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"
)

var manualUpdateReadinessTimeout = 90 * time.Second

func superviseManualUpdate(dataDir, binaryPath, attemptedVersion, serviceName string) error {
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
	ctx, cancel := context.WithTimeout(context.Background(), manualUpdateReadinessTimeout)
	defer cancel()
	ready, err := waitForReadyMarker(ctx, dataDir, attemptedVersion)
	if err != nil {
		return err
	}
	if ready {
		if err := finalizePendingUpdate(currentPath, dataDir, *record); err != nil {
			return fmt.Errorf("update: finalize ready release: %w", err)
		}
		return nil
	}
	if err := stopService(serviceName); err != nil {
		return fmt.Errorf("update: stop unhealthy candidate for rollback: %w", err)
	}
	if err := rollbackPendingUpdate(currentPath, dataDir, *record); err != nil {
		return fmt.Errorf("update: roll back unhealthy candidate: %w", err)
	}
	if err := restartService(serviceName); err != nil {
		return fmt.Errorf("update: restart previous release after rollback: %w", err)
	}
	return fmt.Errorf("update: release %s did not reach readiness and was rolled back", attemptedVersion)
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
