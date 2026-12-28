package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
)

// ApplyStagedUpdate verifies and installs a service-owned staged release.
// The caller must restart the process after this function returns applied=true.
func (c *Client) ApplyStagedUpdate(ctx context.Context, dataDir, currentPath, currentVersion, branch string, serviceUID int) (bool, error) {
	if !paths.IsPrivileged() {
		return false, errors.New("update: applying a staged system update requires the original elevated start")
	}
	canonicalBranch, validBranch := config.NormalizeUpdateBranch(branch)
	if !validBranch {
		return false, errors.New("update: staged update channel is invalid")
	}
	currentPath, err := filepath.EvalSymlinks(currentPath)
	if err != nil {
		return false, fmt.Errorf("update: resolve installed binary: %w", err)
	}
	if _, err := os.Lstat(PendingUpdatePath(currentPath)); err == nil {
		return false, errors.New("update: a previous update is still pending")
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("update: inspect pending update: %w", err)
	}
	stageDir := filepath.Join(dataDir, "update")
	stagedPath := filepath.Join(stageDir, paths.ProjectName()+".new")
	if _, err := os.Lstat(stagedPath); os.IsNotExist(err) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("update: inspect staged binary: %w", err)
	}
	versionPath := stagedPath + ".version"
	stagedVersion, err := readOwnedStagedVersion(versionPath, serviceUID)
	if err != nil {
		return discardStagedFailure(stagedPath, err)
	}
	if !validUpdateVersion(stagedVersion) {
		return discardStagedFailure(stagedPath, errors.New("update: staged release version is invalid"))
	}
	copyPath, err := copyOwnedStagedFile(stagedPath, filepath.Dir(currentPath), serviceUID)
	if err != nil {
		return discardStagedFailure(stagedPath, err)
	}
	defer func() { _ = os.Remove(copyPath) }()
	requestCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client := *c
	client.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	releases, err := client.listReleases(requestCtx)
	if err != nil {
		return discardStagedFailure(stagedPath, err)
	}
	var candidate *Release
	var currentPublished time.Time
	haveCurrent := false
	for i := range releases {
		item := &releases[i]
		if item.TagName == stagedVersion {
			candidate = item
		}
		if currentVersion != "devel" && item.TagName == currentVersion {
			currentPublished = item.PublishedAt.UTC()
			haveCurrent = true
		}
	}
	if candidate == nil || !matchesBranch(*candidate, canonicalBranch) || !releaseIsNewer(*candidate, currentVersion, currentPublished, haveCurrent, version.BuildEpoch()) {
		return discardStagedFailure(stagedPath, errors.New("update: staged release is unavailable or no longer newer than the running version"))
	}
	assetName := getBinaryName()
	var checksumURL string
	for _, asset := range candidate.Assets {
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
			break
		}
	}
	if checksumURL == "" {
		return discardStagedFailure(stagedPath, errors.New("update: official release has no checksum asset"))
	}
	expectedHash, err := client.fetchChecksum(requestCtx, checksumURL, assetName)
	if err != nil {
		return discardStagedFailure(stagedPath, fmt.Errorf("update: fetch official staged checksum: %w", err))
	}
	if err := verifyChecksum(copyPath, expectedHash); err != nil {
		return discardStagedFailure(stagedPath, err)
	}
	currentInfo, err := os.Stat(currentPath)
	if err != nil || !currentInfo.Mode().IsRegular() {
		return discardStagedFailure(stagedPath, errors.New("update: installed binary is unavailable or not a regular file"))
	}
	if err := preserveInstallMetadata(copyPath, currentInfo); err != nil {
		return discardStagedFailure(stagedPath, fmt.Errorf("update: set protected candidate metadata: %w", err))
	}
	if err := preserveInstallOwner(copyPath, currentPath); err != nil {
		return discardStagedFailure(stagedPath, fmt.Errorf("update: preserve installed binary owner: %w", err))
	}
	readyMarker, err := UpdateMarkerPath(dataDir, stagedVersion, "ready")
	if err != nil {
		return false, err
	}
	if err := os.Remove(readyMarker); err != nil && !os.IsNotExist(err) {
		return discardStagedFailure(stagedPath, fmt.Errorf("update: remove stale readiness marker: %w", err))
	}
	if _, err := os.Lstat(PreviousBinaryPath(currentPath)); err == nil {
		return false, errors.New("update: previous binary still exists; pending recovery is required")
	} else if !os.IsNotExist(err) {
		return false, fmt.Errorf("update: inspect previous binary: %w", err)
	}
	if err := WritePendingUpdate(currentPath, PendingUpdate{PreviousVersion: currentVersion, AttemptedVersion: stagedVersion, Attempt: stagedVersion}); err != nil {
		return discardStagedFailure(stagedPath, fmt.Errorf("update: create pending update record: %w", err))
	}
	if err := WriteAttemptMarker(dataDir, stagedVersion); err != nil {
		_ = os.Remove(PendingUpdatePath(currentPath))
		return discardStagedFailure(stagedPath, err)
	}
	if err := replaceBinary(currentPath, copyPath); err != nil {
		if _, backupErr := os.Lstat(PreviousBinaryPath(currentPath)); os.IsNotExist(backupErr) {
			_ = os.Remove(PendingUpdatePath(currentPath))
			_ = RemoveUpdateMarkers(dataDir, stagedVersion)
		}
		return discardStagedFailure(stagedPath, err)
	}
	if err := discardStagedFiles(stagedPath); err != nil {
		return true, err
	}
	return true, nil
}

func readOwnedStagedVersion(path string, serviceUID int) (string, error) {
	file, err := openOwnedStagedFile(path, serviceUID)
	if err != nil {
		return "", fmt.Errorf("update: open staged release metadata: %w", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, 130))
	if err != nil || len(data) > 128 {
		return "", errors.New("update: staged release metadata is invalid")
	}
	return strings.TrimSpace(string(data)), nil
}

func copyOwnedStagedFile(sourcePath, installDir string, serviceUID int) (string, error) {
	source, err := openOwnedStagedFile(sourcePath, serviceUID)
	if err != nil {
		return "", fmt.Errorf("update: open staged binary: %w", err)
	}
	defer func() { _ = source.Close() }()
	tmp, err := os.CreateTemp(installDir, ".update-protected-*")
	if err != nil {
		return "", fmt.Errorf("update: create protected install copy: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("update: protect install copy: %w", err)
	}
	if _, err := io.Copy(tmp, source); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("update: copy staged binary: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("update: sync protected install copy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("update: close protected install copy: %w", err)
	}
	cleanup = false
	return tmpPath, nil
}

func discardStagedFiles(stagedPath string) error {
	var removeErr error
	for _, path := range []string{stagedPath, stagedPath + ".sha256", stagedPath + ".version"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			removeErr = errors.Join(removeErr, err)
		}
	}
	return removeErr
}

func discardStagedFailure(stagedPath string, cause error) (bool, error) {
	if err := discardStagedFiles(stagedPath); err != nil {
		return false, errors.Join(cause, fmt.Errorf("update: remove staged files after failure: %w", err))
	}
	return false, cause
}
