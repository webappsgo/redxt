// Package update implements AI.md PART 23 "Update Command" — the
// self-update mechanism for the server binary: checking the GitHub
// Releases API on a configured channel, verifying the SHA-256
// checksum of a downloaded release asset, replacing the running
// binary, and restarting the service.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/retry"
)

// repoOwner and repoName are the fixed GitHub coordinates this build
// checks for updates, per IDEA.md {project_org}/{project_name}.
const (
	repoOwner      = "webappsgo"
	repoName       = "redxt"
	defaultAPIBase = "https://api.github.com"
)

// Logger is the narrow logging surface this package needs, matching
// the shape used by src/scheduler so callers can pass their existing
// logger without an adapter.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

// ManualUpdateAuditEvent describes a lifecycle event from a supervised
// update without exposing filesystem paths or credentials.
type ManualUpdateAuditEvent struct {
	Event            string
	PreviousVersion  string
	AttemptedVersion string
	FailureStage     string
	Reason           string
}

// Release is one GitHub Releases API entry.
type Release struct {
	TagName     string    `json:"tag_name"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []Asset   `json:"assets"`
}

// Asset is one downloadable file attached to a Release.
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// Client queries the GitHub Releases API and performs the update flow.
// The zero value is usable; APIBase and HTTPClient exist so tests can
// point at an httptest.Server instead of the real network.
type Client struct {
	// APIBase overrides the GitHub API origin. Empty uses defaultAPIBase.
	APIBase string
	// HTTPClient overrides the client used for API and asset requests.
	// Nil uses http.DefaultClient.
	HTTPClient *http.Client
	// RetryPolicy overrides the PART 9 retry policy. Nil uses the defaults.
	RetryPolicy *retry.Policy
}

// NewClient returns a Client configured against the real GitHub API.
func NewClient() *Client {
	return &Client{}
}

func (c *Client) apiBase() string {
	if c.APIBase == "" {
		return defaultAPIBase
	}
	return c.APIBase
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient == nil {
		return http.DefaultClient
	}
	return c.HTTPClient
}

func (c *Client) retryPolicy() retry.Policy {
	if c.RetryPolicy != nil {
		return *c.RetryPolicy
	}
	return retry.DefaultPolicy()
}

// listReleases fetches every release from the GitHub Releases API. A 404
// response (no releases exist yet) returns (nil, nil), per AI.md PART 23
// "HTTP 404 from GitHub API means no updates available".
func (c *Client) listReleases(ctx context.Context) ([]Release, error) {
	url := c.apiBase() + "/repos/" + repoOwner + "/" + repoName + "/releases"

	var body []byte
	var status int
	err := retry.DoWithPolicy(ctx, c.retryPolicy(), func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/vnd.github.v3+json")
		req.Header.Set("User-Agent", version.UserAgent())

		resp, err := c.httpClient().Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()

		status = resp.StatusCode
		if status != http.StatusOK && status != http.StatusNotFound {
			return retry.HTTPError(resp)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return err
		}
		body = b
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("update: list releases: %w", err)
	}

	if status == http.StatusNotFound {
		return nil, nil
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("update: GitHub API error: %d", status)
	}

	var releases []Release
	if err := json.Unmarshal(body, &releases); err != nil {
		return nil, fmt.Errorf("update: decode releases: %w", err)
	}
	return releases, nil
}

var (
	stableTagPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	betaTagPattern   = regexp.MustCompile(`^[0-9]{14}-beta$`)
)

// matchesBranch implements the cumulative channel rule from AI.md PART 23.
func matchesBranch(r Release, branch string) bool {
	branch, _ = config.NormalizeUpdateBranch(branch)
	isDevel := r.TagName == "devel" && r.Prerelease
	isBeta := validBetaTag(r.TagName) && r.Prerelease
	isStable := validStableTag(r.TagName) && !r.Prerelease
	switch branch {
	case "beta":
		return isBeta || isStable
	case "devel":
		return isDevel || isBeta || isStable
	default:
		return isStable
	}
}

func validStableTag(tag string) bool {
	return stableTagPattern.MatchString(tag)
}

func validBetaTag(tag string) bool {
	if !betaTagPattern.MatchString(tag) {
		return false
	}
	_, err := time.Parse("20060102150405-beta", tag)
	return err == nil
}

func stableVersionParts(tag string) ([3]string, bool) {
	match := stableTagPattern.FindStringSubmatch(tag)
	if match == nil {
		return [3]string{}, false
	}
	var parts [3]string
	for i := range parts {
		parts[i] = match[i+1]
	}
	return parts, true
}

func compareStableTags(a, b string) int {
	left, leftOK := stableVersionParts(a)
	right, rightOK := stableVersionParts(b)
	if !leftOK || !rightOK {
		return 0
	}
	for i := range left {
		if len(left[i]) < len(right[i]) || (len(left[i]) == len(right[i]) && left[i] < right[i]) {
			return -1
		}
		if len(left[i]) > len(right[i]) || (len(left[i]) == len(right[i]) && left[i] > right[i]) {
			return 1
		}
	}
	return 0
}

func betaTagTime(tag string) time.Time {
	parsed, _ := time.Parse("20060102150405-beta", tag)
	return parsed
}

func releaseIsNewer(candidate Release, currentVersion string, currentPublished time.Time, haveCurrent bool, buildEpoch int64) bool {
	switch {
	case validStableTag(candidate.TagName) && validStableTag(currentVersion):
		return compareStableTags(candidate.TagName, currentVersion) > 0
	case validBetaTag(candidate.TagName) && validBetaTag(currentVersion):
		return betaTagTime(candidate.TagName).After(betaTagTime(currentVersion))
	case candidate.TagName == "devel" && currentVersion == "devel":
		if haveCurrent {
			return candidate.PublishedAt.Sub(currentPublished) > time.Hour
		}
		return candidate.PublishedAt.Unix()-buildEpoch > int64(time.Hour/time.Second)
	default:
		base := time.Unix(buildEpoch, 0).UTC()
		if haveCurrent {
			base = currentPublished.UTC()
		}
		if candidate.TagName == "devel" {
			return candidate.PublishedAt.Sub(base) > time.Hour
		}
		return candidate.PublishedAt.After(base)
	}
}

// selectLatest follows PART 23 release ordering and cross-format freshness.
func selectLatest(releases []Release, currentVersion, branch string, buildEpoch int64) *Release {
	var currentPublished time.Time
	haveCurrent := false
	for i := range releases {
		if releases[i].TagName == currentVersion {
			currentPublished = releases[i].PublishedAt.UTC()
			haveCurrent = true
		}
	}

	var stable, beta, devel *Release
	for i := range releases {
		r := &releases[i]
		if !matchesBranch(*r, branch) || !releaseIsNewer(*r, currentVersion, currentPublished, haveCurrent, buildEpoch) {
			continue
		}
		switch {
		case validStableTag(r.TagName):
			if stable == nil || compareStableTags(r.TagName, stable.TagName) > 0 {
				stable = r
			}
		case validBetaTag(r.TagName):
			if beta == nil || betaTagTime(r.TagName).After(betaTagTime(beta.TagName)) {
				beta = r
			}
		case r.TagName == "devel":
			if devel == nil || r.PublishedAt.After(devel.PublishedAt) {
				devel = r
			}
		}
	}

	branch, _ = config.NormalizeUpdateBranch(branch)
	switch branch {
	case "stable":
		return stable
	case "beta":
		if stable == nil {
			return beta
		}
		if beta == nil || !beta.PublishedAt.After(stable.PublishedAt) {
			return stable
		}
		return beta
	default:
		var newest *Release
		for _, candidate := range []*Release{stable, beta, devel} {
			if candidate != nil && (newest == nil || candidate.PublishedAt.After(newest.PublishedAt)) {
				newest = candidate
			}
		}
		return newest
	}
}

// filterEligible drops releases that have not yet aged past deferDays as
// of now, per AI.md PART 23 "Defer Semantics (defer_days)". deferDays <= 0
// means every release is immediately eligible.
func filterEligible(releases []Release, deferDays int, now time.Time) []Release {
	if deferDays <= 0 {
		return releases
	}
	threshold := time.Duration(deferDays) * 24 * time.Hour
	eligible := make([]Release, 0, len(releases))
	for _, r := range releases {
		if r.TagName == "devel" {
			eligible = append(eligible, r)
			continue
		}
		if now.UTC().Sub(r.PublishedAt.UTC()) >= threshold {
			eligible = append(eligible, r)
		}
	}
	return eligible
}

// CheckLatest returns the newest release on branch, ignoring defer_days.
// This is what a manual "--update check"/"--update yes" always sees, per
// AI.md PART 23 "an explicit operator action overrides the defer window".
// A nil Release with a nil error means the running version is current.
func (c *Client) CheckLatest(ctx context.Context, currentVersion, branch string) (*Release, error) {
	releases, err := c.listReleases(ctx)
	if err != nil {
		return nil, err
	}
	if releases == nil {
		return nil, nil
	}
	return selectLatest(releases, currentVersion, branch, version.BuildEpoch()), nil
}

// CheckEligible returns the newest release on branch that is both newer
// than currentVersion and has aged past deferDays as of now. This is what
// the scheduled update_check task sees, per AI.md PART 23 "Defer Semantics".
func (c *Client) CheckEligible(ctx context.Context, currentVersion, branch string, deferDays int, now time.Time) (*Release, error) {
	releases, err := c.listReleases(ctx)
	if err != nil {
		return nil, err
	}
	if releases == nil {
		return nil, nil
	}
	eligible := filterEligible(releases, deferDays, now)
	return selectLatest(eligible, currentVersion, branch, version.BuildEpoch()), nil
}

// getBinaryName returns the release asset name expected for this
// platform: "{project_name}-{GOOS}-{GOARCH}", ".exe" on Windows.
func getBinaryName() string {
	name := paths.ProjectName() + "-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// fetchChecksum downloads a release's sha256.txt (standard "sha256sum"
// output: "{hash}  {filename}" per line) and returns the hex digest for
// the line matching assetName.
func (c *Client) fetchChecksum(ctx context.Context, url, assetName string) (string, error) {
	if !validReleaseAssetURL(c.apiBase(), url) {
		return "", fmt.Errorf("update: checksum asset URL is not trusted")
	}
	var body []byte
	err := retry.DoWithPolicy(ctx, c.retryPolicy(), func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", version.UserAgent())
		resp, err := c.httpClient().Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.Request == nil || !validReleaseAssetURL(c.apiBase(), resp.Request.URL.String()) {
			return fmt.Errorf("update: checksum redirect is not trusted")
		}
		if resp.StatusCode != http.StatusOK {
			return retry.HTTPError(resp)
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return err
	})
	if err != nil {
		return "", err
	}
	return parseChecksum(body, assetName)
}

func (c *Client) downloadAsset(ctx context.Context, url string, target *os.File, operation string) error {
	return retry.DoWithPolicy(ctx, c.retryPolicy(), func() error {
		if err := target.Truncate(0); err != nil {
			return fmt.Errorf("update: reset %s: %w", operation, err)
		}
		if _, err := target.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("update: reset %s: %w", operation, err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", version.UserAgent())
		resp, err := c.httpClient().Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.Request == nil || !validReleaseAssetURL(c.apiBase(), resp.Request.URL.String()) {
			return fmt.Errorf("update: %s redirect is not trusted", operation)
		}
		if resp.StatusCode != http.StatusOK {
			return retry.HTTPError(resp)
		}
		if _, err := io.Copy(target, resp.Body); err != nil {
			return fmt.Errorf("update: %s: %w", operation, err)
		}
		return nil
	})
}

// parseChecksum scans standard "sha256sum" output for the hex digest of
// assetName. A malformed line (wrong field count) is skipped, not fatal.
func parseChecksum(body []byte, assetName string) (string, error) {
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == assetName {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("update: no checksum entry for %s in sha256.txt", assetName)
}

// verifyChecksum confirms filePath's SHA-256 digest matches expectedHash.
func verifyChecksum(filePath, expectedHash string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}

	actualHash := hex.EncodeToString(h.Sum(nil))
	if actualHash != expectedHash {
		return fmt.Errorf("update: checksum mismatch: expected %s, got %s", expectedHash, actualHash)
	}
	return nil
}

// DoUpdate downloads release's binary asset for this platform, verifies
// its SHA-256 checksum against the release's mandatory sha256.txt asset,
// and replaces the binary at currentPath, per AI.md PART 23 "Update Flow"
// steps 2-4. Checksum verification is mandatory: a release with no
// sha256.txt asset is refused rather than installed unverified.
func (c *Client) DoUpdate(ctx context.Context, release *Release, currentPath string) error {
	assetName := getBinaryName()
	var downloadURL, checksumURL string
	for _, asset := range release.Assets {
		switch asset.Name {
		case assetName:
			downloadURL = asset.BrowserDownloadURL
		case "sha256.txt":
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if downloadURL == "" {
		return fmt.Errorf("update: no binary asset %q in release %s", assetName, release.TagName)
	}
	if checksumURL == "" {
		return fmt.Errorf("update: no sha256.txt asset found in release %s - refusing unverified update", release.TagName)
	}
	if !validReleaseAssetURL(c.apiBase(), downloadURL) || !validReleaseAssetURL(c.apiBase(), checksumURL) {
		return fmt.Errorf("update: release asset URL is not trusted")
	}

	tmpFile, err := os.CreateTemp("", paths.ProjectName()+"-update-*")
	if err != nil {
		return fmt.Errorf("update: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	err = c.downloadAsset(ctx, downloadURL, tmpFile, "download binary")
	_ = tmpFile.Close()
	if err != nil {
		return err
	}

	expectedHash, err := c.fetchChecksum(ctx, checksumURL, assetName)
	if err != nil {
		return fmt.Errorf("update: fetch checksum: %w", err)
	}
	if err := verifyChecksum(tmpPath, expectedHash); err != nil {
		return err
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0o755); err != nil {
			return fmt.Errorf("update: set permissions: %w", err)
		}
	}

	resolvedPath, err := filepath.EvalSymlinks(currentPath)
	if err != nil {
		return fmt.Errorf("update: resolve symlinks: %w", err)
	}

	return replaceBinary(resolvedPath, tmpPath)
}

// StageUpdate downloads and verifies a release into the service-writable
// update directory. The staged path is deliberately untrusted: elevated
// startup must reopen it without following symlinks and independently fetch
// the official checksum before it can be installed.
func (c *Client) StageUpdate(ctx context.Context, release *Release, dataDir, currentPath string) error {
	if release == nil || !validUpdateVersion(release.TagName) {
		return fmt.Errorf("update: invalid release")
	}
	if _, err := os.Lstat(PendingUpdatePath(currentPath)); err == nil {
		return fmt.Errorf("update: a previous update is still pending")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("update: inspect pending update: %w", err)
	}
	assetName := getBinaryName()
	var downloadURL, checksumURL string
	for _, asset := range release.Assets {
		switch asset.Name {
		case assetName:
			downloadURL = asset.BrowserDownloadURL
		case "sha256.txt":
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if downloadURL == "" || checksumURL == "" {
		return fmt.Errorf("update: release %s is missing its binary or checksum asset", release.TagName)
	}
	if !validReleaseAssetURL(c.apiBase(), downloadURL) || !validReleaseAssetURL(c.apiBase(), checksumURL) {
		return fmt.Errorf("update: release asset URL is not trusted")
	}
	stageDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return fmt.Errorf("update: create staging directory: %w", err)
	}
	stagedPath := filepath.Join(stageDir, paths.ProjectName()+".new")
	checksumPath := stagedPath + ".sha256"
	versionPath := stagedPath + ".version"
	for _, path := range []string{stagedPath, checksumPath, versionPath} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("update: staged update already exists")
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("update: inspect staged update: %w", err)
		}
	}

	tmp, err := os.CreateTemp(stageDir, ".update-*")
	if err != nil {
		return fmt.Errorf("update: create staged temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("update: set staged file permissions: %w", err)
	}
	copyErr := c.downloadAsset(ctx, downloadURL, tmp, "download staged binary")
	if copyErr == nil {
		copyErr = tmp.Sync()
	}
	if closeErr := tmp.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		return fmt.Errorf("update: stage binary: %w", copyErr)
	}
	expectedHash, err := c.fetchChecksum(ctx, checksumURL, assetName)
	if err != nil {
		return fmt.Errorf("update: fetch staged checksum: %w", err)
	}
	if err := verifyChecksum(tmpPath, expectedHash); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, stagedPath); err != nil {
		return fmt.Errorf("update: publish staged binary: %w", err)
	}
	if err := writePrivateAtomicBytes(checksumPath, []byte(expectedHash+"  "+assetName+"\n")); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("update: write informational staged checksum: %w", err)
	}
	if err := writePrivateAtomicBytes(versionPath, []byte(release.TagName+"\n")); err != nil {
		_ = os.Remove(stagedPath)
		_ = os.Remove(checksumPath)
		return fmt.Errorf("update: write staged release version: %w", err)
	}
	return nil
}

// Update performs the full "--update yes" flow: it checks branch for the
// true latest release (ignoring defer_days), and if newer than
// currentVersion, downloads, verifies, installs it at binaryPath, and
// restarts serviceName's service. A nil Release with a nil error means
// the running version is already current.
func (c *Client) Update(ctx context.Context, currentVersion, branch, binaryPath, serviceName string) (*Release, error) {
	return c.UpdateWithDataDir(ctx, currentVersion, branch, paths.Resolve().Data, binaryPath, serviceName)
}

// UpdateWithDataDir runs the explicit manual update flow using the already
// resolved data directory for one-shot attempt and readiness markers.
func (c *Client) UpdateWithDataDir(ctx context.Context, currentVersion, branch, dataDir, binaryPath, serviceName string) (*Release, error) {
	return c.UpdateWithDataDirAudited(ctx, currentVersion, branch, dataDir, binaryPath, serviceName, nil)
}

// UpdateWithDataDirAudited runs a manual update and reports finalization or
// rollback events to the caller's configured audit log.
func (c *Client) UpdateWithDataDirAudited(ctx context.Context, currentVersion, branch, dataDir, binaryPath, serviceName string, audit func(ManualUpdateAuditEvent)) (*Release, error) {
	release, err := c.CheckLatest(ctx, currentVersion, branch)
	if err != nil {
		return nil, err
	}
	if release == nil {
		return nil, nil
	}
	if err := c.prepareManualUpdate(ctx, release, currentVersion, dataDir, binaryPath); err != nil {
		return nil, err
	}
	restartErr := restartService(serviceName)
	if restartErr != nil {
		executable, executableErr := filepath.EvalSymlinks(binaryPath)
		windowsService := runtime.GOOS == "windows" && executableErr == nil && isWindowsServiceInstall(executable)
		if !windowsService {
			return release, restartErr
		}
	}
	if err := superviseManualUpdate(dataDir, binaryPath, release.TagName, serviceName, audit); err != nil {
		return release, errors.Join(restartErr, err)
	}
	return release, nil
}

// SetBranch validates and persists update.branch to the config file, per
// AI.md PART 23 "--update branch {name} writes update.branch to the
// config file — the config is the single source of truth". branch is
// accepted case-insensitively; rolling aliases normalize to devel.
func SetBranch(cfg *config.Config, branch string) error {
	canonical, ok := config.NormalizeUpdateBranch(branch)
	if !ok {
		return fmt.Errorf("update: invalid branch %q: must be stable, beta, or devel", branch)
	}
	cfg.Server.Update.Branch = canonical
	return cfg.Save()
}

// CheckForUpdate is the update_check scheduler task entry point, per
// AI.md PART 23 "Scheduled Check (update_check Task)". It looks for the
// newest release on branch that is eligible under deferDays as of now
// and, when found, calls notify (which may be nil). When autoInstall is
// true it additionally downloads, verifies, installs the release at
// binaryPath, and restarts serviceName's service; when false it only
// notifies, per "auto_install: false ... never touches the binary".
func (c *Client) CheckForUpdate(ctx context.Context, currentVersion, branch string, deferDays int, autoInstall bool, binaryPath, serviceName string, notify func(*Release), logger Logger) error {
	return c.CheckForUpdateWithResult(ctx, currentVersion, branch, deferDays, autoInstall, binaryPath, serviceName, notify, nil, logger)
}

// CheckForUpdateWithResult is CheckForUpdate with a callback after a
// successful check, including checks where no newer release exists.
func (c *Client) CheckForUpdateWithResult(ctx context.Context, currentVersion, branch string, deferDays int, autoInstall bool, binaryPath, serviceName string, notify func(*Release), record func(*Release) error, logger Logger) error {
	release, err := c.CheckEligible(ctx, currentVersion, branch, deferDays, time.Now())
	if err != nil {
		return err
	}
	if record != nil {
		if err := record(release); err != nil {
			return fmt.Errorf("update: record successful check: %w", err)
		}
	}
	if release == nil {
		return nil
	}
	if notify != nil {
		notify(release)
	}
	if !autoInstall {
		return nil
	}
	if err := c.DoUpdate(ctx, release, binaryPath); err != nil {
		return err
	}
	if logger != nil {
		logger.Infof("update: installed %s, restarting", release.TagName)
	}
	return restartService(serviceName)
}
