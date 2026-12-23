package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/retry"
	"github.com/webappsgo/redxt/src/update"
)

type agentRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type agentDiscovery struct {
	API struct {
		CurrentVersion string `json:"current_version"`
	} `json:"api"`
	AgentVersions   map[string]agentRelease `json:"agent_versions"`
	AgentMinVersion string                  `json:"agent_min_version"`
}

type agentUpdateState struct {
	discovery agentDiscovery
	platform  string
	current   string
	release   agentRelease
	published bool
	available bool
	required  bool
}

var agentStableVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
var agentBetaVersion = regexp.MustCompile(`^[0-9]{14}-beta$`)
var agentDevelVersion = regexp.MustCompile(`^(devel|[0-9a-fA-F]{7,40})$`)

// maybeUpdateAgent handles explicit checks and installations. The daemon calls
// the same decision path on connect and on its configured update interval.
func maybeUpdateAgent(client *HTTPClient, action string, out, errOut io.Writer) int {
	lang := client.outputLanguage()
	if client.BaseURL == "" {
		writeAgentUpdateError(client, errOut, "no_server", nil)
		return 1
	}
	if client.Token == "" {
		writeAgentUpdateError(client, errOut, "token_required", nil)
		return 1
	}
	state, err := checkAgentUpdate(client)
	if err != nil {
		writeAgentUpdateError(client, errOut, "check_failed", map[string]string{"error": err.Error()})
		return 1
	}
	doc, platform, release := state.discovery, state.platform, state.release
	current, ok, available, belowMinimum := state.current, state.published, state.available, state.required
	if action == "check" {
		if available {
			_, _ = fmt.Fprintln(out, i18n.TranslateFormat(lang, "update.agent.available", map[string]string{"version": release.Version, "current": current}))
		} else if !ok {
			writeAgentUpdateError(client, errOut, "no_release", map[string]string{"platform": platform, "current": current})
		} else {
			_, _ = fmt.Fprintln(out, i18n.TranslateFormat(lang, "update.agent.up_to_date", map[string]string{"version": current}))
		}
		if belowMinimum {
			writeForcedAgentUpdate(client, errOut, current, doc.AgentMinVersion)
			return 1
		}
		if !ok {
			return 1
		}
		return 0
	}
	if !available {
		if belowMinimum {
			writeForcedAgentUpdate(client, errOut, current, doc.AgentMinVersion)
			return 1
		}
		if !ok {
			writeAgentUpdateError(client, errOut, "no_release", map[string]string{"platform": platform, "current": current})
			return 1
		}
		_, _ = fmt.Fprintln(out, i18n.TranslateFormat(lang, "update.agent.up_to_date", map[string]string{"version": current}))
		return 0
	}
	if action != "yes" {
		_, _ = fmt.Fprintln(out, i18n.TranslateFormat(lang, "update.agent.install_hint", map[string]string{"version": release.Version}))
		return 0
	}
	return installAgentState(client, state, errOut)
}

func installAgentState(client *HTTPClient, state agentUpdateState, errOut io.Writer, dataDirs ...string) int {
	minimum := state.discovery.AgentMinVersion
	if state.required {
		meetsMinimum, err := agentVersionBelowMinimum(state.release.Version, minimum)
		if err != nil || meetsMinimum {
			writeForcedAgentUpdate(client, errOut, state.current, minimum)
			writeAgentUpdateError(client, errOut, "published_below_minimum", map[string]string{"version": state.release.Version, "minimum": minimum})
			return 1
		}
	}
	agentUpdateEvent(errOut, "agent.update_started", state.current, state.release.Version)
	dataDir := paths.Resolve().Data
	if len(dataDirs) > 0 && dataDirs[0] != "" {
		dataDir = dataDirs[0]
	}
	if err := writePendingAgentUpdate(dataDir, state.current, state.release.Version); err != nil {
		writeAgentUpdateError(client, errOut, "pending_failed", map[string]string{"error": err.Error()})
		return 1
	}
	if err := installAgentRelease(client, state.discovery.API.CurrentVersion, state.platform, state.release); err != nil {
		_ = os.Remove(pendingAgentUpdatePath(dataDir))
		event := "agent.update_failed"
		if strings.Contains(err.Error(), "checksum") {
			event = "agent.update_checksum_invalid"
		}
		agentUpdateEvent(errOut, event, state.current, state.release.Version)
		writeAgentUpdateError(client, errOut, "failed", map[string]string{"error": err.Error()})
		return 1
	}
	// Service managers restart the process after EX_TEMPFAIL (75).
	return 75
}

func writeForcedAgentUpdate(client *HTTPClient, out io.Writer, current, minimum string) {
	agentUpdateEvent(out, "agent.update_forced", current, minimum)
	writeAgentUpdateError(client, out, "below_minimum", map[string]string{"current": current, "minimum": minimum})
}

func writeAgentUpdateError(client *HTTPClient, output io.Writer, key string, values map[string]string) {
	lang := client.outputLanguage()
	message := i18n.TranslateFormat(lang, "update.agent."+key, values)
	_, _ = fmt.Fprintf(output, "%s: %s\n", i18n.Translate(lang, "common.error"), message)
}

func writeAgentUpdateWarning(client *HTTPClient, output io.Writer, key string, values map[string]string) {
	_, _ = fmt.Fprintln(output, i18n.TranslateFormat(client.outputLanguage(), "update.agent."+key, values))
}

type pendingAgentUpdate struct {
	OldVersion string `json:"old_version"`
	NewVersion string `json:"new_version"`
}

func pendingAgentUpdatePath(dataDir string) string {
	return filepath.Join(dataDir, "agent", "update-pending.json")
}

func writePendingAgentUpdate(dataDir, oldVersion, newVersion string) error {
	if oldVersion == "" || newVersion == "" || oldVersion == newVersion {
		return fmt.Errorf("invalid update versions")
	}
	path := pendingAgentUpdatePath(dataDir)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(pendingAgentUpdate{OldVersion: oldVersion, NewVersion: newVersion})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".update-pending-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func completePendingAgentUpdate(dataDir string, out io.Writer) {
	path := pendingAgentUpdatePath(dataDir)
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var pending pendingAgentUpdate
	if json.Unmarshal(data, &pending) != nil || pending.OldVersion == "" || pending.NewVersion != version.Version() {
		_ = os.Remove(path)
		return
	}
	agentUpdateEvent(out, "agent.update_completed", pending.OldVersion, pending.NewVersion)
	_ = os.Remove(path)
}

func checkAgentUpdate(client *HTTPClient) (agentUpdateState, error) {
	if client.BaseURL == "" || client.Token == "" {
		return agentUpdateState{}, fmt.Errorf("agent update checks require a server and agent token")
	}
	var envelope struct {
		OK   bool           `json:"ok"`
		Data agentDiscovery `json:"data"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	response, err := client.GetContext(ctx, "/api/autodiscover", &envelope)
	cancel()
	if err != nil {
		return agentUpdateState{}, err
	}
	if response.StatusCode != http.StatusOK || !envelope.OK {
		return agentUpdateState{}, fmt.Errorf("server returned HTTP %d", response.StatusCode)
	}
	state := agentUpdateState{
		discovery: envelope.Data,
		platform:  runtime.GOOS + "-" + runtime.GOARCH,
		current:   version.Version(),
	}
	state.required, err = agentVersionBelowMinimum(state.current, state.discovery.AgentMinVersion)
	if err != nil {
		return agentUpdateState{}, fmt.Errorf("invalid required agent version: %w", err)
	}
	state.release, state.published = state.discovery.AgentVersions[state.platform]
	if state.published {
		state.available, err = agentVersionNewer(state.current, state.release.Version)
		if err != nil {
			return agentUpdateState{}, fmt.Errorf("invalid published agent version: %w", err)
		}
	}
	return state, nil
}

func installAgentRelease(client *HTTPClient, apiVersion, platform string, release agentRelease) error {
	if !regexp.MustCompile(`^v[0-9]+$`).MatchString(apiVersion) {
		return fmt.Errorf("invalid API version")
	}
	if client.Token == "" {
		return fmt.Errorf("agent updates require an agent token")
	}
	if len(release.SHA256) != sha256.Size*2 {
		return fmt.Errorf("published checksum is invalid")
	}
	if _, err := hex.DecodeString(release.SHA256); err != nil {
		return fmt.Errorf("published checksum is invalid")
	}
	parsed, err := url.Parse(client.BaseURL)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
		return fmt.Errorf("agent updates require HTTPS")
	}
	root, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if temp := os.Getenv("TMPDIR"); temp != "" {
		root = temp
	}
	base := filepath.Join(root, ".local", "tmp", paths.ProjectOrg(), paths.InternalName())
	if os.Getenv("TMPDIR") != "" {
		base = filepath.Join(root, paths.ProjectOrg(), paths.InternalName())
	}
	runs := filepath.Join(base, "runs")
	if err := os.MkdirAll(runs, 0o700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(runs, "run-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "agent.update.tmp")
	filename := fmt.Sprintf("%s-agent-%s", paths.ProjectName(), platform)
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	downloadCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := downloadAgentBinary(downloadCtx, client, apiVersion, filename, tmp); err != nil {
		return err
	}
	if err := update.VerifyChecksum(tmp, strings.ToLower(release.SHA256)); err != nil {
		return fmt.Errorf("checksum verification failed: %w", err)
	}
	current, err := os.Executable()
	if err != nil {
		return err
	}
	current, err = filepath.EvalSymlinks(current)
	if err != nil {
		return err
	}
	info, err := os.Lstat(current)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("agent install path is not a regular file")
	}
	stage, err := os.CreateTemp(filepath.Dir(current), "."+filepath.Base(current)+".update-")
	if err != nil {
		return fmt.Errorf("cannot write agent install path %s: %w", current, err)
	}
	stagePath := stage.Name()
	defer func() { _ = os.Remove(stagePath) }()
	source, err := os.Open(tmp)
	if err != nil {
		_ = stage.Close()
		return err
	}
	_, copyErr := io.Copy(stage, source)
	closeErr := source.Close()
	if copyErr != nil {
		_ = stage.Close()
		return copyErr
	}
	if closeErr != nil {
		_ = stage.Close()
		return closeErr
	}
	if err := stage.Sync(); err != nil {
		_ = stage.Close()
		return err
	}
	if err := stage.Chmod(0o700); err != nil {
		_ = stage.Close()
		return err
	}
	if err := stage.Close(); err != nil {
		return err
	}
	return update.ReplaceBinary(current, stagePath)
}

func downloadAgentBinary(ctx context.Context, client *HTTPClient, apiVersion, filename, destination string) error {
	f, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	requestURL := client.BaseURL + "/api/" + apiVersion + "/agent/binaries/" + filename
	err = retry.DoHTTPRead(ctx, http.DefaultClient, retry.DefaultPolicy(), func() (*http.Request, error) {
		req, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
		if requestErr != nil {
			return nil, requestErr
		}
		req.Header.Set("User-Agent", UserAgent())
		req.Header.Set("Accept-Language", client.outputLanguage())
		req.Header.Set("Authorization", "Bearer "+client.Token)
		req.Header.Set("Accept", "application/octet-stream")
		return req, nil
	}, func(resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("download returned HTTP %d", resp.StatusCode)
		}
		if err := f.Truncate(0); err != nil {
			return err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.Copy(f, resp.Body); err != nil {
			return err
		}
		return f.Sync()
	})
	closeErr := f.Close()
	return errors.Join(err, closeErr)
}

func agentVersionBelowMinimum(current, minimum string) (bool, error) {
	if minimum == "" {
		return false, nil
	}
	channel, err := agentVersionChannel(minimum)
	if err != nil {
		return false, err
	}
	currentChannel, err := agentVersionChannel(current)
	if err != nil {
		return false, err
	}
	if currentChannel != channel {
		return true, nil
	}
	if channel == "stable" {
		return compareAgentTriples(current, minimum) < 0, nil
	}
	if channel == "beta" {
		return current[:14] < minimum[:14], nil
	}
	return current != minimum, nil
}

func agentVersionNewer(current, published string) (bool, error) {
	currentChannel, err := agentVersionChannel(current)
	if err != nil {
		return false, err
	}
	publishedChannel, err := agentVersionChannel(published)
	if err != nil {
		return false, err
	}
	if currentChannel != publishedChannel {
		return true, nil
	}
	if currentChannel == "stable" {
		return compareAgentTriples(published, current) > 0, nil
	}
	if currentChannel == "beta" {
		return published[:14] > current[:14], nil
	}
	return current != published, nil
}

func agentVersionChannel(value string) (string, error) {
	switch {
	case agentStableVersion.MatchString(value):
		return "stable", nil
	case agentBetaVersion.MatchString(value):
		return "beta", nil
	case agentDevelVersion.MatchString(value):
		return "devel", nil
	default:
		return "", fmt.Errorf("unsupported version %q", value)
	}
}

func compareAgentTriples(left, right string) int {
	a, b := strings.Split(left, "."), strings.Split(right, ".")
	for i := range a {
		if len(a[i]) < len(b[i]) || len(a[i]) == len(b[i]) && a[i] < b[i] {
			return -1
		}
		if len(a[i]) > len(b[i]) || len(a[i]) == len(b[i]) && a[i] > b[i] {
			return 1
		}
	}
	return 0
}

func agentUpdateEvent(out io.Writer, event, current, target string) {
	_, _ = fmt.Fprintf(out, "audit: %s current_version=%q version=%q\n", event, current, target)
}
