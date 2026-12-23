package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/retry"
	"github.com/webappsgo/redxt/src/update"
)

type cliRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type cliDiscovery struct {
	API struct {
		CurrentVersion string `json:"current_version"`
	} `json:"api"`
	CLIVersions   map[string]cliRelease `json:"cli_versions"`
	CLIMinVersion string                `json:"cli_min_version"`
}

var (
	stableVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	betaVersionPattern   = regexp.MustCompile(`^[0-9]{14}-beta$`)
	develVersionPattern  = regexp.MustCompile(`^(devel|[0-9a-fA-F]{7,40})$`)
	apiVersionPattern    = regexp.MustCompile(`^v[0-9]+$`)
)

var errCLIChecksumInvalid = errors.New("published CLI checksum did not match")

// maybeUpdateCLI checks the server's published CLI release before a command
// makes any feature request. It returns false when the invocation is handled
// by --update or must stop for a required minimum version.
func maybeUpdateCLI(client *HTTPClient, cfg *Config, opts *Options, in io.Reader, out, errOut io.Writer, interactive bool) (bool, int) {
	lang := i18n.ResolveOutputLanguage(opts.Lang, cfg.Lang)
	if client.BaseURL == "" {
		if opts.Update != "" {
			writeCLIUpdateError(errOut, lang, "no_server", nil)
			return false, 1
		}
		return true, 0
	}

	discovery, err := readCLIDiscovery(client)
	if err != nil {
		if opts.Update != "" {
			writeCLIUpdateError(errOut, lang, "check_failed", map[string]string{"error": err.Error()})
			return false, 1
		}
		return true, 0
	}

	current := Version
	platform := runtime.GOOS + "-" + runtime.GOARCH
	release, published := discovery.CLIVersions[platform]
	if err := validateCLIMinimumChannel(discovery.CLIMinVersion, discovery.CLIVersions); err != nil {
		writeCLIUpdateError(errOut, lang, "invalid_minimum", map[string]string{"error": err.Error()})
		return false, 1
	}
	belowMinimum, err := versionBelowMinimum(current, discovery.CLIMinVersion)
	if err != nil {
		writeCLIUpdateError(errOut, lang, "invalid_minimum", map[string]string{"error": err.Error()})
		return false, 1
	}
	available := false
	if published {
		available, err = releaseIsNewer(current, release.Version)
		if err != nil {
			writeCLIUpdateError(errOut, lang, "invalid_release", map[string]string{"error": err.Error()})
			if opts.Update != "" || belowMinimum {
				return false, 1
			}
			return true, 0
		}
	}

	if opts.Update == "check" {
		if available {
			_, _ = fmt.Fprintln(out, i18n.TranslateFormat(lang, "update.cli.available", map[string]string{"version": release.Version, "current": current}))
		} else {
			_, _ = fmt.Fprintln(out, i18n.TranslateFormat(lang, "update.cli.up_to_date", map[string]string{"version": current}))
		}
		if belowMinimum {
			writeForcedUpdate(errOut, current, discovery.CLIMinVersion, lang)
			return false, 1
		}
		return false, 0
	}
	if opts.Update == "yes" && !available {
		if belowMinimum {
			writeForcedUpdate(errOut, current, discovery.CLIMinVersion, lang)
			return false, 1
		}
		_, _ = fmt.Fprintln(out, i18n.TranslateFormat(lang, "update.cli.up_to_date", map[string]string{"version": current}))
		return false, 0
	}

	if !available {
		if belowMinimum {
			writeForcedUpdate(errOut, current, discovery.CLIMinVersion, lang)
			return false, 1
		}
		return true, 0
	}

	force := opts.Update == "yes"
	if !force && interactive {
		_, _ = fmt.Fprint(out, i18n.TranslateFormat(lang, "update.cli.prompt", map[string]string{"version": release.Version}))
		force = promptForCLIUpdate(in)
	}
	if !force && !interactive && cfg.Update.Auto {
		force = true
	}
	if !force {
		if belowMinimum {
			writeForcedUpdate(errOut, current, discovery.CLIMinVersion, lang)
			return false, 1
		}
		_, _ = fmt.Fprintln(errOut, i18n.TranslateFormat(lang, "update.cli.install_warning", map[string]string{"program": BinaryName(), "version": release.Version}))
		if opts.Update == "check" {
			return false, 0
		}
		return true, 0
	}

	currentPath, err := os.Executable()
	if err != nil {
		writeCLIUpdateError(errOut, lang, "resolve_binary", map[string]string{"error": err.Error()})
		return false, 1
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		writeCLIUpdateError(errOut, lang, "resolve_path", map[string]string{"error": err.Error()})
		return false, 1
	}
	if err := installCLIRelease(client, discovery.API.CurrentVersion, platform, release, currentPath); err != nil {
		if errors.Is(err, errCLIChecksumInvalid) {
			emitCLIUpdate(errOut, "cli.update_checksum_invalid", map[string]string{"current_version": current, "new_version": release.Version, "os_arch": platform})
		}
		writeCLIUpdateError(errOut, lang, "failed", map[string]string{"error": err.Error()})
		return false, 1
	}
	_ = os.Setenv("REDXT_CLI_UPDATE_OLD_VERSION", current)
	_ = os.Setenv("REDXT_CLI_UPDATE_NEW_VERSION", release.Version)
	_ = os.Setenv("REDXT_CLI_UPDATE_OS_ARCH", platform)
	if err := update.RestartSelf(); err != nil {
		_ = os.Unsetenv("REDXT_CLI_UPDATE_OLD_VERSION")
		_ = os.Unsetenv("REDXT_CLI_UPDATE_NEW_VERSION")
		_ = os.Unsetenv("REDXT_CLI_UPDATE_OS_ARCH")
		writeCLIUpdateError(errOut, lang, "restart_failed", map[string]string{"error": err.Error()})
		return false, 1
	}
	return false, 0
}

func promptForCLIUpdate(in io.Reader) bool {
	if in == nil {
		return false
	}
	var answer strings.Builder
	var next [1]byte
	for answer.Len() < 16 {
		n, err := in.Read(next[:])
		if n > 0 {
			if next[0] == '\n' {
				break
			}
			if next[0] != '\r' {
				answer.WriteByte(next[0])
			}
		}
		if err != nil {
			break
		}
	}
	value := strings.TrimSpace(answer.String())
	return strings.EqualFold(value, "y") || strings.EqualFold(value, "yes")
}

func readCLIDiscovery(client *HTTPClient) (cliDiscovery, error) {
	var envelope struct {
		OK   bool         `json:"ok"`
		Data cliDiscovery `json:"data"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	response, err := client.GetContext(ctx, "/api/autodiscover", &envelope)
	if err != nil {
		return cliDiscovery{}, err
	}
	if response.StatusCode != 200 || !envelope.OK {
		return cliDiscovery{}, fmt.Errorf("server returned HTTP %d", response.StatusCode)
	}
	return envelope.Data, nil
}

func validateCLIMinimumChannel(minimum string, releases map[string]cliRelease) error {
	if strings.TrimSpace(minimum) == "" {
		return nil
	}
	minimumChannel, err := versionChannel(minimum)
	if err != nil {
		return err
	}
	activeChannel := ""
	for _, release := range releases {
		channel, err := versionChannel(release.Version)
		if err != nil {
			return fmt.Errorf("invalid published CLI version %q: %w", release.Version, err)
		}
		if activeChannel != "" && activeChannel != channel {
			return fmt.Errorf("published CLI versions use more than one release channel")
		}
		activeChannel = channel
	}
	if activeChannel != "" && minimumChannel != activeChannel {
		return fmt.Errorf("minimum %q does not match the published %s channel", minimum, activeChannel)
	}
	return nil
}

func versionBelowMinimum(current, minimum string) (bool, error) {
	if strings.TrimSpace(minimum) == "" {
		return false, nil
	}
	channel, err := versionChannel(minimum)
	if err != nil {
		return false, err
	}
	if versionChannelUnchecked(current) != channel {
		return true, nil
	}
	switch channel {
	case "stable":
		return compareTriples(current, minimum) < 0, nil
	case "beta":
		return current[:14] < minimum[:14], nil
	default:
		return current != minimum, nil
	}
}

func releaseIsNewer(current, published string) (bool, error) {
	currentChannel, err := versionChannel(current)
	if err != nil {
		return false, err
	}
	publishedChannel, err := versionChannel(published)
	if err != nil {
		return false, err
	}
	if currentChannel != publishedChannel {
		return true, nil
	}
	switch currentChannel {
	case "stable":
		return compareTriples(published, current) > 0, nil
	case "beta":
		return published[:14] > current[:14], nil
	default:
		return published != current, nil
	}
}

func versionChannel(value string) (string, error) {
	channel := versionChannelUnchecked(value)
	if channel == "stable" && !stableVersionPattern.MatchString(value) {
		return "", fmt.Errorf("invalid stable version %q", value)
	}
	if channel == "beta" && !betaVersionPattern.MatchString(value) {
		return "", fmt.Errorf("invalid beta version %q", value)
	}
	if channel == "devel" && !develVersionPattern.MatchString(value) {
		return "", fmt.Errorf("invalid devel version %q", value)
	}
	return channel, nil
}

func versionChannelUnchecked(value string) string {
	if stableVersionPattern.MatchString(value) {
		return "stable"
	}
	if betaVersionPattern.MatchString(value) {
		return "beta"
	}
	return "devel"
}

func compareTriples(left, right string) int {
	leftParts, rightParts := strings.Split(left, "."), strings.Split(right, ".")
	for i := range leftParts {
		if len(leftParts[i]) < len(rightParts[i]) || len(leftParts[i]) == len(rightParts[i]) && leftParts[i] < rightParts[i] {
			return -1
		}
		if len(leftParts[i]) > len(rightParts[i]) || len(leftParts[i]) == len(rightParts[i]) && leftParts[i] > rightParts[i] {
			return 1
		}
	}
	return 0
}

func installCLIRelease(client *HTTPClient, apiVersion, platform string, release cliRelease, currentPath string) error {
	if !apiVersionPattern.MatchString(apiVersion) {
		return fmt.Errorf("server returned invalid API version %q", apiVersion)
	}
	if len(release.SHA256) != sha256.Size*2 {
		return fmt.Errorf("server published no valid SHA-256 for %s", release.Version)
	}
	if _, err := hex.DecodeString(release.SHA256); err != nil {
		return fmt.Errorf("server published an invalid SHA-256 for %s", release.Version)
	}
	if err := requireHTTPS(client.BaseURL); err != nil {
		return err
	}
	orgDir := filepath.Join(os.TempDir(), paths.ProjectOrg())
	if err := os.MkdirAll(orgDir, 0o700); err != nil {
		return fmt.Errorf("create project temp directory: %w", err)
	}
	tempRoot, err := os.MkdirTemp(orgDir, paths.InternalName()+"-")
	if err != nil {
		return fmt.Errorf("create update temp directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tempRoot) }()
	if err := os.Chmod(tempRoot, 0o700); err != nil {
		return fmt.Errorf("secure update temp directory: %w", err)
	}
	runsDir := filepath.Join(tempRoot, "runs")
	if err := os.Mkdir(runsDir, 0o700); err != nil {
		return fmt.Errorf("create update runs directory: %w", err)
	}
	runDir, err := os.MkdirTemp(runsDir, "run-")
	if err != nil {
		return fmt.Errorf("create update run directory: %w", err)
	}
	tmpPath := filepath.Join(runDir, "cli.update.tmp")
	filename := fmt.Sprintf("%s-cli-%s", paths.ProjectName(), platform)
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	if err := client.download(context.Background(), "/api/"+apiVersion+"/cli/binaries/"+filename, tmpPath); err != nil {
		return fmt.Errorf("download %s: %w", release.Version, err)
	}
	if err := update.VerifyChecksum(tmpPath, strings.ToLower(release.SHA256)); err != nil {
		return fmt.Errorf("%w: %v", errCLIChecksumInvalid, err)
	}
	currentInfo, err := os.Lstat(currentPath)
	if err != nil || !currentInfo.Mode().IsRegular() {
		return fmt.Errorf("current binary is not a regular file")
	}
	if err := checkInstallDirectory(filepath.Dir(currentPath)); err != nil {
		return fmt.Errorf("you do not have permission to update %s; ask your admin or move the binary to a writable path", currentPath)
	}
	stage, err := os.CreateTemp(filepath.Dir(currentPath), "."+filepath.Base(currentPath)+".update-*")
	if err != nil {
		return fmt.Errorf("stage update beside current binary: %w", err)
	}
	stagePath := stage.Name()
	defer func() { _ = os.Remove(stagePath) }()
	source, err := os.Open(tmpPath)
	if err != nil {
		_ = stage.Close()
		return fmt.Errorf("open downloaded update: %w", err)
	}
	_, copyErr := io.Copy(stage, source)
	closeSourceErr := source.Close()
	if copyErr != nil {
		_ = stage.Close()
		return fmt.Errorf("stage update: %w", copyErr)
	}
	if closeSourceErr != nil {
		_ = stage.Close()
		return fmt.Errorf("close downloaded update: %w", closeSourceErr)
	}
	if err := stage.Sync(); err != nil {
		_ = stage.Close()
		return fmt.Errorf("sync staged update: %w", err)
	}
	if err := stage.Chmod(0o700); err != nil {
		_ = stage.Close()
		return fmt.Errorf("set staged update permissions: %w", err)
	}
	if err := stage.Close(); err != nil {
		return fmt.Errorf("close staged update: %w", err)
	}
	if err := update.ReplaceBinary(currentPath, stagePath); err != nil {
		return err
	}
	return nil
}

func (c *HTTPClient) download(ctx context.Context, path, destination string) error {
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = retry.DoHTTPRead(ctx, c.client, retry.DefaultPolicy(), func() (*http.Request, error) {
		return c.newRequest(ctx, path)
	}, func(response *http.Response) error {
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("server returned HTTP %d", response.StatusCode)
		}
		if err := file.Truncate(0); err != nil {
			return err
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.Copy(file, response.Body); err != nil {
			return err
		}
		return file.Sync()
	})
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func (c *HTTPClient) newRequest(ctx context.Context, path string) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", UserAgent())
	request.Header.Set("Accept", "application/octet-stream")
	request.Header.Set("Accept-Language", c.outputLanguage())
	if c.Token != "" {
		request.Header.Set("Authorization", "Bearer "+c.Token)
	}
	return request, nil
}

func requireHTTPS(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("invalid server URL")
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme == "http" {
		if ip := net.ParseIP(parsed.Hostname()); ip != nil && ip.IsLoopback() || strings.EqualFold(parsed.Hostname(), "localhost") {
			return nil
		}
	}
	return fmt.Errorf("CLI updates require HTTPS")
}

func checkInstallDirectory(directory string) error {
	testFile, err := os.CreateTemp(directory, ".redxt-update-check-*")
	if err != nil {
		return err
	}
	name := testFile.Name()
	if err := testFile.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Remove(name)
}

func writeForcedUpdate(out io.Writer, current, minimum, lang string) {
	writeCLIUpdateError(out, lang, "below_minimum", map[string]string{"current": current, "minimum": minimum, "program": BinaryName()})
	emitCLIUpdate(out, "cli.update_forced", map[string]string{"current_version": current, "minimum": minimum})
}

func writeCLIUpdateError(out io.Writer, lang, key string, values map[string]string) {
	message := i18n.TranslateFormat(lang, "update.cli."+key, values)
	_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "common.error"), message)
}

func completePendingCLIUpdate(errOut io.Writer) {
	oldVersion := os.Getenv("REDXT_CLI_UPDATE_OLD_VERSION")
	newVersion := os.Getenv("REDXT_CLI_UPDATE_NEW_VERSION")
	platform := os.Getenv("REDXT_CLI_UPDATE_OS_ARCH")
	if oldVersion == "" || newVersion == "" || platform == "" {
		return
	}
	_ = os.Unsetenv("REDXT_CLI_UPDATE_OLD_VERSION")
	_ = os.Unsetenv("REDXT_CLI_UPDATE_NEW_VERSION")
	_ = os.Unsetenv("REDXT_CLI_UPDATE_OS_ARCH")
	emitCLIUpdate(errOut, "cli.update_completed", map[string]string{"old_version": oldVersion, "new_version": newVersion, "os_arch": platform})
}

func emitCLIUpdate(errOut io.Writer, event string, fields map[string]string) {
	logCLIUpdate(event, fields)
	_, _ = fmt.Fprintf(errOut, "audit: %s", event)
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		_, _ = fmt.Fprintf(errOut, " %s=%q", key, fields[key])
	}
	_, _ = fmt.Fprintln(errOut)
}

func logCLIUpdate(event string, fields map[string]string) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	path := filepath.Join(home, ".local", "log", paths.ProjectOrg(), paths.InternalName(), "cli.log")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = file.Close() }()
	_ = file.Chmod(0o600)
	_, _ = fmt.Fprintf(file, "%s %s", time.Now().UTC().Format(time.RFC3339), event)
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		_, _ = fmt.Fprintf(file, " %s=%q", key, fields[key])
	}
	_, _ = fmt.Fprintln(file)
}
