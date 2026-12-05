package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/webappsgo/redxt/src/common/banner"
	"github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/paths"
)

var agentAPIVersionPattern = regexp.MustCompile(`^v[0-9]+$`)

type agentAPIEnvelope struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data"`
	Error   string          `json:"error"`
	Message string          `json:"message"`
}

func agentAPIBase(cfg *Config) (string, error) {
	apiVersion := strings.TrimSpace(cfg.Server.APIVersion)
	adminPath := strings.TrimSpace(cfg.Server.AdminPath)
	if !agentAPIVersionPattern.MatchString(apiVersion) || !config.IsAdminPath(adminPath) {
		return "", fmt.Errorf("invalid agent API version or admin path in configuration")
	}
	return "/api/" + apiVersion + "/server/" + url.PathEscape(adminPath) + "/agents", nil
}

func registerAgent(ctx context.Context, client *HTTPClient, cfg *Config, cfgPath string) error {
	base, err := agentAPIBase(cfg)
	if err != nil {
		return err
	}
	hostname := strings.TrimSpace(cfg.Identity.Hostname)
	if hostname == "" {
		hostname, err = os.Hostname()
		if err != nil {
			return fmt.Errorf("detect agent hostname: %w", err)
		}
	}
	shortHostname := strings.SplitN(hostname, ".", 2)[0]
	interval, err := collectionInterval(cfg)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(cfg.Identity.DisplayName)
	request := map[string]any{
		"hostname":         hostname,
		"os":               runtime.GOOS,
		"arch":             runtime.GOARCH,
		"version":          version.Version(),
		"interval_seconds": durationSeconds(interval),
		"tags":             cfg.Identity.Tags,
		"display_name":     name,
	}
	var envelope agentAPIEnvelope
	response, err := client.PostJSON(ctx, base+"/register", request, &envelope)
	if err != nil {
		return fmt.Errorf("register agent: %w", err)
	}
	if response.StatusCode == http.StatusConflict {
		if err := verifyRegisteredAgent(ctx, client, base, interval); err != nil {
			return err
		}
	} else if response.StatusCode != http.StatusOK || !envelope.OK {
		return fmt.Errorf("register agent: server returned HTTP %d (%s)", response.StatusCode, envelope.Error)
	}
	if name == "" {
		cfg.Identity.DisplayName = shortHostname
	}
	cfg.Server.Primary = client.BaseURL
	cfg.Auth.Token = client.Token
	if err := SaveConfig(cfgPath, cfg); err != nil {
		return fmt.Errorf("save registered agent configuration: %w", err)
	}
	return nil
}

func verifyRegisteredAgent(ctx context.Context, client *HTTPClient, base string, interval time.Duration) error {
	var envelope agentAPIEnvelope
	response, err := client.PostJSON(ctx, base+"/heartbeat", heartbeatPayload(interval, time.Since(agentStartTime()).Seconds(), "", false), &envelope)
	if err != nil {
		return fmt.Errorf("verify registered agent token: %w", err)
	}
	if response.StatusCode != http.StatusOK || !envelope.OK {
		return fmt.Errorf("agent registration was already used and heartbeat failed (HTTP %d)", response.StatusCode)
	}
	return nil
}

func testAgent(ctx context.Context, client *HTTPClient, cfg *Config, out, errOut io.Writer) int {
	_, _ = fmt.Fprintf(out, "Testing connection to %s...\n", client.BaseURL)
	if client.Token == "" {
		_, _ = fmt.Fprintln(errOut, "test requires a registered agent token")
		return 1
	}
	interval, err := collectionInterval(cfg)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, err)
		return 1
	}
	if err := sendAgentHeartbeat(ctx, client, cfg, interval, processStartedAt, "", false, errOut); err != nil {
		return 1
	}
	_, _ = fmt.Fprintf(out, "Connection successful: %s\nAuthentication valid\nAgent registered\n", client.BaseURL)
	return 0
}

func heartbeatPayload(interval time.Duration, uptime float64, updateAvailable string, updateRequired bool) map[string]any {
	return map[string]any{
		"uptime_seconds":   int64(uptime),
		"interval_seconds": durationSeconds(interval),
		"version":          version.Version(),
		"update_available": updateAvailable,
		"update_required":  updateRequired,
	}
}

var processStartedAt = time.Now()

func agentStartTime() time.Time { return processStartedAt }

func runAgent(ctx context.Context, client *HTTPClient, cfg *Config, appMode mode.State, forceColor *bool, cfgPath, dataDir string, output, errOutput io.Writer) int {
	completePendingAgentUpdate(dataDir, errOutput)
	if client.BaseURL == "" {
		_, _ = fmt.Fprintln(errOutput, "no server configured (use --server or set server.primary in agent.yml)")
		return 1
	}
	if client.Token == "" {
		_, _ = fmt.Fprintln(errOutput, "no agent token configured (use --token-file or auth.token in agent.yml)")
		return 1
	}
	timeout, err := time.ParseDuration(cfg.Server.Timeout)
	if err != nil || timeout <= 0 {
		_, _ = fmt.Fprintf(errOutput, "invalid server.timeout %q\n", cfg.Server.Timeout)
		return 1
	}
	client.client.Timeout = timeout
	interval, err := collectionInterval(cfg)
	if err != nil {
		_, _ = fmt.Fprintf(errOutput, "%v\n", err)
		return 1
	}
	banner.Print(agentStartupBanner(BinaryName(), client, cfg, appMode, forceColor, output))
	if err := refreshAgentCluster(client, cfg, cfgPath); err != nil {
		_, _ = fmt.Fprintf(errOutput, "discover agent cluster: %v\n", err)
	}
	if err := registerAgent(ctx, client, cfg, cfgPath); err != nil {
		if failoverErr := failoverAgent(ctx, client, cfg, cfgPath); failoverErr != nil {
			_, _ = fmt.Fprintf(errOutput, "%v (%v)\n", err, failoverErr)
			return 1
		}
		if retryErr := registerAgent(ctx, client, cfg, cfgPath); retryErr != nil {
			_, _ = fmt.Fprintf(errOutput, "%v\n", retryErr)
			return 1
		}
	}
	buffer, err := openMetricBuffer(dataDir, cfg.Collection.BufferSize)
	if err != nil {
		_, _ = fmt.Fprintf(errOutput, "open offline metric buffer: %v\n", err)
		return 1
	}
	updateState := agentUpdateState{current: version.Version()}
	if state, err := checkAgentUpdate(client); err != nil {
		_, _ = fmt.Fprintf(errOutput, "agent update check failed: %v\n", err)
	} else {
		updateState = state
	}
	updateAvailable := ""
	if updateState.available {
		updateAvailable = updateState.release.Version
	}
	updateRequired := updateState.required
	if updateRequired {
		agentUpdateEvent(errOutput, "agent.update_forced", updateState.current, updateState.discovery.AgentMinVersion)
	}
	if cfg.Update.Auto && updateState.available {
		if err := flushMetricBuffer(ctx, client, cfg, buffer, errOutput); err != nil {
			return 1
		}
		if code := installAgentState(client, updateState, errOutput, dataDir); code == 75 {
			return code
		}
	}
	_, _ = fmt.Fprintf(output, "Agent connected to %s as %s\n", client.BaseURL, cfg.Identity.DisplayName)
	healthEvery, err := parsePositiveDuration(cfg.Health.Interval, "health.interval")
	if err != nil {
		_, _ = fmt.Fprintln(errOutput, err)
		return 1
	}
	updateEvery, err := parsePositiveDuration(cfg.Update.CheckInterval, "update.check_interval")
	if err != nil {
		_, _ = fmt.Fprintln(errOutput, err)
		return 1
	}
	collectTicker := time.NewTicker(interval)
	defer collectTicker.Stop()
	healthTicker := time.NewTicker(healthEvery)
	defer healthTicker.Stop()
	updateTicker := time.NewTicker(updateEvery)
	defer updateTicker.Stop()
	if cfg.Collection.Enabled && !updateRequired {
		collectAndSend(ctx, client, cfg, buffer, interval, errOutput)
	}
	if cfg.Health.Enabled {
		_ = sendAgentHeartbeat(ctx, client, cfg, interval, processStartedAt, updateAvailable, updateRequired, errOutput)
	}
	for {
		select {
		case <-ctx.Done():
			_ = flushMetricBuffer(ctx, client, cfg, buffer, errOutput)
			return 0
		case <-collectTicker.C:
			if cfg.Collection.Enabled && !updateRequired {
				collectAndSend(ctx, client, cfg, buffer, interval, errOutput)
			}
		case <-healthTicker.C:
			if cfg.Health.Enabled {
				if err := sendAgentHeartbeat(ctx, client, cfg, interval, processStartedAt, updateAvailable, updateRequired, errOutput); err != nil {
					if clusterErr := refreshAgentCluster(client, cfg, cfgPath); clusterErr != nil {
						_, _ = fmt.Fprintf(errOutput, "refresh agent cluster: %v\n", clusterErr)
					}
					if failoverErr := failoverAgent(ctx, client, cfg, cfgPath); failoverErr == nil {
						_ = sendAgentHeartbeat(ctx, client, cfg, interval, processStartedAt, updateAvailable, updateRequired, errOutput)
					} else {
						_, _ = fmt.Fprintf(errOutput, "agent failover failed: %v\n", failoverErr)
					}
				} else if err := refreshAgentCluster(client, cfg, cfgPath); err != nil {
					_, _ = fmt.Fprintf(errOutput, "refresh agent cluster: %v\n", err)
				}
			}
		case <-updateTicker.C:
			if state, err := checkAgentUpdate(client); err == nil {
				updateState = state
				updateAvailable = ""
				if state.available {
					updateAvailable = state.release.Version
				}
				updateRequired = state.required
				if updateRequired {
					agentUpdateEvent(errOutput, "agent.update_forced", state.current, state.discovery.AgentMinVersion)
				}
			} else {
				_, _ = fmt.Fprintf(errOutput, "agent update check failed: %v\n", err)
			}
			if cfg.Update.Auto && updateState.available {
				if err := flushMetricBuffer(ctx, client, cfg, buffer, errOutput); err != nil {
					continue
				}
				code := installAgentState(client, updateState, errOutput, dataDir)
				if code == 75 {
					return 75
				}
			}
			if cfg.Health.Enabled {
				_ = sendAgentHeartbeat(ctx, client, cfg, interval, processStartedAt, updateAvailable, updateRequired, errOutput)
			}
		}
	}
}

func agentStartupBanner(name string, client *HTTPClient, cfg *Config, appMode mode.State, forceColor *bool, out io.Writer) banner.Banner {
	hostname := strings.TrimSpace(cfg.Identity.Hostname)
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	modeLine := "Running in mode: " + appMode.GetAppModeString()
	groups := [][]banner.Line{
		{{Plain: name + " · " + version.Version(), Fancy: "🚀 " + name + " · 📦 " + version.Version()}},
		{{Icon: appMode.Icon(), Plain: modeLine}},
	}
	identityLines := []banner.Line{{Icon: "📡", Plain: "Server: " + client.BaseURL}}
	if hostname != "" {
		identityLines = append(identityLines, banner.Line{Icon: "🏷️", Plain: "Hostname: " + hostname})
	}
	if len(cfg.Identity.Tags) > 0 {
		identityLines = append(identityLines, banner.Line{Icon: "🏷️", Plain: "Tags: " + strings.Join(cfg.Identity.Tags, ", ")})
	}
	groups = append(groups, identityLines)
	zone := os.Getenv("TZ")
	if zone == "" {
		zone = "America/New_York"
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		location, _ = time.LoadLocation("America/New_York")
	}
	started := agentStartTime().In(location).Format("January 02, 2006 at 15:04:05 MST")
	groups = append(groups, []banner.Line{
		{Icon: "⏳", Plain: "Waiting for server (retrying)"},
		{Icon: "✅", Plain: "Agent started on " + started},
	})
	micro := name
	if hostname != "" {
		micro += " " + hostname
	}
	micro += " → " + client.BaseURL
	configuredColor, _ := color.ParseOutputColor(cfg.Output.Color)
	return banner.Banner{
		Groups:      groups,
		Micro:       micro,
		ForceColor:  forceColor,
		ConfigColor: configuredColor,
		Emoji:       cfg.Output.Emoji,
		Out:         out,
	}
}

func collectAndSend(ctx context.Context, client *HTTPClient, cfg *Config, buffer *metricBuffer, interval time.Duration, errOutput io.Writer) {
	collectCtx, cancel := context.WithTimeout(ctx, interval)
	sample, err := collectAgentSample(collectCtx)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(errOutput, "collect host metrics: %v\n", err)
		return
	}
	if err := buffer.add(sample); err != nil {
		_, _ = fmt.Fprintf(errOutput, "persist offline metric buffer: %v\n", err)
		return
	}
	_ = flushMetricBuffer(ctx, client, cfg, buffer, errOutput)
}

func flushMetricBuffer(ctx context.Context, client *HTTPClient, cfg *Config, buffer *metricBuffer, errOutput io.Writer) error {
	limit := cfg.Collection.BatchSize
	if limit < 1 {
		return fmt.Errorf("collection.batch_size must be greater than zero")
	}
	if limit > 100 {
		limit = 100
	}
	base, err := agentAPIBase(cfg)
	if err != nil {
		return err
	}
	for len(buffer.samples) > 0 {
		count := min(limit, len(buffer.samples))
		var envelope struct {
			OK   bool `json:"ok"`
			Data struct {
				Accepted int `json:"accepted"`
			} `json:"data"`
		}
		response, err := client.PostJSON(ctx, base+"/report", map[string]any{"samples": buffer.samples[:count]}, &envelope)
		if err != nil || response.StatusCode != http.StatusOK || !envelope.OK || envelope.Data.Accepted != count {
			if err == nil {
				err = fmt.Errorf("server returned HTTP %d and accepted %d of %d samples", response.StatusCode, envelope.Data.Accepted, count)
			}
			_, _ = fmt.Fprintf(errOutput, "send buffered metrics: %v\n", err)
			return err
		}
		if err := buffer.remove(count); err != nil {
			_, _ = fmt.Fprintf(errOutput, "update offline metric buffer: %v\n", err)
			return err
		}
	}
	return nil
}

func sendAgentHeartbeat(ctx context.Context, client *HTTPClient, cfg *Config, interval time.Duration, started time.Time, updateAvailable string, updateRequired bool, errOutput io.Writer) error {
	base, err := agentAPIBase(cfg)
	if err != nil {
		return err
	}
	var envelope agentAPIEnvelope
	response, err := client.PostJSON(ctx, base+"/heartbeat", heartbeatPayload(interval, time.Since(started).Seconds(), updateAvailable, updateRequired), &envelope)
	if err == nil && response.StatusCode == http.StatusOK && envelope.OK {
		return nil
	}
	if err == nil {
		err = fmt.Errorf("server returned HTTP %d (%s)", response.StatusCode, envelope.Error)
	}
	_, _ = fmt.Fprintf(errOutput, "agent heartbeat failed: %v\n", err)
	return err
}

type agentHealthResponse struct {
	Status  string `json:"status"`
	Cluster struct {
		Primary string   `json:"primary"`
		Nodes   []string `json:"nodes"`
	} `json:"cluster"`
}

func refreshAgentCluster(client *HTTPClient, cfg *Config, cfgPath string) error {
	healthPath := agentHealthPath(cfg)
	if healthPath == "" {
		return fmt.Errorf("invalid agent API version in configuration")
	}
	var health agentHealthResponse
	response, err := client.Get(healthPath, &health)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned HTTP %d", response.StatusCode)
	}
	nodes := make([]string, 0, len(health.Cluster.Nodes))
	seen := make(map[string]struct{}, len(health.Cluster.Nodes))
	for _, raw := range health.Cluster.Nodes {
		node, err := agentClusterOrigin(raw)
		if err != nil {
			continue
		}
		if _, exists := seen[node]; exists {
			continue
		}
		seen[node] = struct{}{}
		nodes = append(nodes, node)
	}
	primary := ""
	if health.Cluster.Primary != "" {
		primary, _ = agentClusterOrigin(health.Cluster.Primary)
	}
	changed := len(cfg.Server.Cluster) != len(nodes) || (primary != "" && cfg.Server.Primary != primary)
	if !changed {
		for i := range nodes {
			if cfg.Server.Cluster[i] != nodes[i] {
				changed = true
				break
			}
		}
	}
	cfg.Server.Cluster = nodes
	if primary != "" {
		cfg.Server.Primary = primary
		client.BaseURL = primary
	}
	if changed {
		if err := SaveConfig(cfgPath, cfg); err != nil {
			return fmt.Errorf("save discovered cluster nodes: %w", err)
		}
	}
	return nil
}

func agentClusterOrigin(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", fmt.Errorf("cluster node must be an HTTPS origin")
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func agentHealthPath(cfg *Config) string {
	apiVersion := strings.TrimSpace(cfg.Server.APIVersion)
	if !agentAPIVersionPattern.MatchString(apiVersion) {
		return ""
	}
	return "/api/" + apiVersion + "/server/healthz"
}

func failoverAgent(ctx context.Context, client *HTTPClient, cfg *Config, cfgPath string) error {
	healthPath := agentHealthPath(cfg)
	if healthPath == "" {
		return fmt.Errorf("invalid agent API version in configuration")
	}
	reconnectDelay, err := parsePositiveDuration(cfg.Server.ReconnectDelay, "server.reconnect_delay")
	if err != nil {
		reconnectDelay = 10 * time.Second
	}
	if err := waitAgentRetry(ctx, reconnectDelay); err != nil {
		return err
	}
	retryDelay, err := parsePositiveDuration(cfg.Server.RetryDelay, "server.retry_delay")
	if err != nil {
		retryDelay = 5 * time.Second
	}
	attempts := cfg.Server.Retry
	if attempts < 1 {
		attempts = 1
	}
	if attempts > 10 {
		attempts = 10
	}
	for _, candidate := range cfg.Server.Cluster {
		node, err := agentClusterOrigin(candidate)
		if err != nil || node == client.BaseURL {
			continue
		}
		for attempt := 0; attempt < attempts; attempt++ {
			previous := client.BaseURL
			client.BaseURL = node
			var health agentHealthResponse
			response, err := client.Get(healthPath, &health)
			if err == nil && response.StatusCode == http.StatusOK {
				cfg.Server.Primary = node
				if err := SaveConfig(cfgPath, cfg); err != nil {
					client.BaseURL = previous
					return fmt.Errorf("save failover server: %w", err)
				}
				return nil
			}
			client.BaseURL = previous
			if attempt+1 < attempts {
				if err := waitAgentRetry(ctx, retryDelay); err != nil {
					return err
				}
			}
		}
	}
	return fmt.Errorf("no healthy cluster node available")
}

func waitAgentRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func collectionInterval(cfg *Config) (time.Duration, error) {
	return parsePositiveDuration(cfg.Collection.Interval, "collection.interval")
}

func parsePositiveDuration(value, name string) (time.Duration, error) {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", name)
	}
	return duration, nil
}

func durationSeconds(duration time.Duration) int {
	seconds := int(duration / time.Second)
	if duration%time.Second != 0 {
		seconds++
	}
	if seconds < 1 {
		return 1
	}
	return seconds
}

func agentDataDir(override string) string {
	if override != "" {
		return override
	}
	return paths.Resolve().Data
}
