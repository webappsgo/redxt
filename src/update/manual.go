package update

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/paths"
)

func (c *Client) prepareManualUpdate(ctx context.Context, release *Release, currentVersion, dataDir, binaryPath string) error {
	if release == nil || !validUpdateVersion(release.TagName) || !validUpdateVersion(currentVersion) {
		return fmt.Errorf("update: invalid release or current version")
	}
	resolvedPath, err := filepath.EvalSymlinks(binaryPath)
	if err != nil {
		return fmt.Errorf("update: resolve installed binary: %w", err)
	}
	currentInfo, err := os.Stat(resolvedPath)
	if err != nil || !currentInfo.Mode().IsRegular() {
		return fmt.Errorf("update: installed binary is unavailable or not a regular file")
	}
	if !paths.IsPrivileged() && !userOwnsInstall(resolvedPath) {
		return fmt.Errorf("update: current user does not own a writable install path")
	}
	for _, path := range []string{PendingUpdatePath(resolvedPath), PreviousBinaryPath(resolvedPath)} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("update: unresolved previous update state exists")
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("update: inspect prior update state: %w", err)
		}
	}
	candidatePath, err := c.downloadVerifiedCandidate(ctx, release, filepath.Dir(resolvedPath))
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(candidatePath) }()
	if err := preserveInstallMetadata(candidatePath, currentInfo); err != nil {
		return err
	}
	if err := preserveInstallOwner(candidatePath, resolvedPath); err != nil {
		return fmt.Errorf("update: preserve installed binary owner: %w", err)
	}
	readyMarker, err := UpdateMarkerPath(dataDir, release.TagName, "ready")
	if err != nil {
		return err
	}
	if err := os.Remove(readyMarker); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("update: remove stale readiness marker: %w", err)
	}
	record := PendingUpdate{PreviousVersion: currentVersion, AttemptedVersion: release.TagName, Attempt: release.TagName}
	if err := WritePendingUpdate(resolvedPath, record); err != nil {
		return fmt.Errorf("update: create pending update record: %w", err)
	}
	cleanupPending := func() {
		_ = os.Remove(PendingUpdatePath(resolvedPath))
		_ = RemoveUpdateMarkers(dataDir, release.TagName)
	}
	if err := WriteAttemptMarker(dataDir, release.TagName); err != nil {
		cleanupPending()
		return err
	}
	if err := replaceBinary(resolvedPath, candidatePath); err != nil {
		if _, backupErr := os.Lstat(PreviousBinaryPath(resolvedPath)); os.IsNotExist(backupErr) {
			cleanupPending()
		}
		return err
	}
	return nil
}

func (c *Client) downloadVerifiedCandidate(ctx context.Context, release *Release, directory string) (string, error) {
	assetName := getBinaryName()
	var binaryURL, checksumURL string
	for _, asset := range release.Assets {
		switch asset.Name {
		case assetName:
			binaryURL = asset.BrowserDownloadURL
		case "sha256.txt":
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if binaryURL == "" || checksumURL == "" {
		return "", fmt.Errorf("update: release %s is missing its binary or checksum asset", release.TagName)
	}
	if !validReleaseAssetURL(c.apiBase(), binaryURL) || !validReleaseAssetURL(c.apiBase(), checksumURL) {
		return "", fmt.Errorf("update: release asset URL is not trusted")
	}
	tmp, err := os.CreateTemp(directory, ".update-candidate-*")
	if err != nil {
		return "", fmt.Errorf("update: create protected candidate: %w", err)
	}
	tmpPath := tmp.Name()
	removeOnError := true
	defer func() {
		if removeOnError {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o700); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("update: set candidate permissions: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, binaryURL, nil)
	if err != nil {
		_ = tmp.Close()
		return "", err
	}
	req.Header.Set("User-Agent", version.UserAgent())
	resp, err := c.httpClient().Do(req)
	if err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("update: download binary: %w", err)
	}
	if resp.Request == nil || !validReleaseAssetURL(c.apiBase(), resp.Request.URL.String()) {
		_ = resp.Body.Close()
		_ = tmp.Close()
		return "", fmt.Errorf("update: binary redirect is not trusted")
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = tmp.Close()
		return "", fmt.Errorf("update: binary download failed: %d", resp.StatusCode)
	}
	_, copyErr := io.Copy(tmp, resp.Body)
	closeBodyErr := resp.Body.Close()
	if copyErr == nil {
		copyErr = closeBodyErr
	}
	if copyErr == nil {
		copyErr = tmp.Sync()
	}
	if closeErr := tmp.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		return "", fmt.Errorf("update: write candidate: %w", copyErr)
	}
	expectedHash, err := c.fetchChecksum(ctx, checksumURL, assetName)
	if err != nil {
		return "", fmt.Errorf("update: fetch checksum: %w", err)
	}
	if err := verifyChecksum(tmpPath, expectedHash); err != nil {
		return "", err
	}
	removeOnError = false
	return tmpPath, nil
}
