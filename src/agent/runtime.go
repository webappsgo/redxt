package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/webappsgo/redxt/src/common/banner"
	"github.com/webappsgo/redxt/src/common/color"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	reddns "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/mode"
	"github.com/webappsgo/redxt/src/paths"
	"github.com/webappsgo/redxt/src/pidfile"
	"github.com/webappsgo/redxt/src/security"
)

var agentAPIVersionPattern = regexp.MustCompile(`^v[0-9]+$`)
var agentOrgSlugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

const maxAgentReportSamples = 1000

type agentAPIEnvelope struct {
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data"`
	Error   string          `json:"error"`
	Message string          `json:"message"`
}

func agentAPIBase(cfg *Config, token string) (string, error) {
	apiVersion := strings.TrimSpace(cfg.Server.APIVersion)
	if !agentAPIVersionPattern.MatchString(apiVersion) {
		return "", fmt.Errorf("invalid agent API version in configuration")
	}
	prefix := "/api/" + apiVersion
	switch {
	case strings.HasPrefix(token, "adm_"):
		adminPath := strings.TrimSpace(cfg.Server.AdminPath)
		if !config.IsAdminPath(adminPath) {
			return "", fmt.Errorf("invalid agent admin path in configuration")
		}
		return prefix + "/server/" + url.PathEscape(adminPath) + "/agents", nil
	case strings.HasPrefix(token, "usr_"):
		return prefix + "/users/agents", nil
	case strings.HasPrefix(token, "org_"):
		org := strings.TrimSpace(cfg.Auth.Org)
		if org == "" {
			return "", fmt.Errorf("an organization agent needs --org")
		}
		if !agentOrgSlugPattern.MatchString(org) {
			return "", fmt.Errorf("invalid organization slug")
		}
		return prefix + "/orgs/" + url.PathEscape(org) + "/agents", nil
	default:
		return "", fmt.Errorf("invalid agent token prefix")
	}
}

func registerAgent(ctx context.Context, client *HTTPClient, cfg *Config, cfgPath string) error {
	base, err := agentAPIBase(cfg, client.Token)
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
	privateKey, err := agentInstructionPrivateKey(cfg)
	if err != nil {
		return err
	}
	publicKey, err := security.AgentEncryptionPublicKey(privateKey)
	if err != nil {
		return fmt.Errorf("prepare agent instruction encryption key: %w", err)
	}
	if err := SaveConfig(cfgPath, cfg); err != nil {
		return fmt.Errorf("save agent instruction encryption key: %w", err)
	}
	request := map[string]any{
		"hostname":               hostname,
		"os":                     runtime.GOOS,
		"arch":                   runtime.GOARCH,
		"version":                version.Version(),
		"interval_seconds":       durationSeconds(interval),
		"tags":                   cfg.Identity.Tags,
		"display_name":           name,
		"instruction_public_key": base64.RawURLEncoding.EncodeToString(publicKey),
	}
	var envelope agentAPIEnvelope
	response, err := client.PostJSON(ctx, base+"/register", request, &envelope)
	if err != nil {
		return fmt.Errorf("register agent: %w", err)
	}
	if response.StatusCode == http.StatusConflict {
		if err := verifyRegisteredAgent(ctx, client, cfg, base, interval); err != nil {
			return err
		}
	} else if response.StatusCode != http.StatusOK || !envelope.OK {
		return fmt.Errorf("register agent: server returned HTTP %d (%s)", response.StatusCode, envelope.Error)
	} else {
		var registration struct {
			AgentID    string `json:"agent_id"`
			SigningKey struct {
				KeyID     string `json:"kid"`
				PublicKey string `json:"public_key"`
			} `json:"signing_key"`
		}
		if err := json.Unmarshal(envelope.Data, &registration); err != nil {
			return fmt.Errorf("register agent: decode signing key: %w", err)
		}
		publicKey, err := base64.RawURLEncoding.DecodeString(registration.SigningKey.PublicKey)
		if err != nil || len(publicKey) != 32 || registration.SigningKey.KeyID != security.AgentSigningKeyID(publicKey) {
			return fmt.Errorf("register agent: server returned an invalid signing key")
		}
		if strings.TrimSpace(registration.AgentID) == "" {
			return fmt.Errorf("register agent: server omitted the agent ID")
		}
		cfg.Identity.AgentID = registration.AgentID
		if cfg.Auth.TrustedSigningKeys == nil {
			cfg.Auth.TrustedSigningKeys = make(map[string]string)
		}
		cfg.Auth.TrustedSigningKeys[registration.SigningKey.KeyID] = registration.SigningKey.PublicKey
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

func verifyRegisteredAgent(ctx context.Context, client *HTTPClient, cfg *Config, base string, interval time.Duration) error {
	var envelope agentAPIEnvelope
	response, err := client.PostJSON(ctx, base+"/heartbeat", heartbeatPayload(cfg, interval, time.Since(agentStartTime()).Seconds(), "", ""), &envelope)
	if err != nil {
		return fmt.Errorf("verify registered agent token: %w", err)
	}
	if response.StatusCode != http.StatusOK || !envelope.OK {
		return fmt.Errorf("agent registration was already used and heartbeat failed (HTTP %d)", response.StatusCode)
	}
	return nil
}

func testAgent(ctx context.Context, client *HTTPClient, cfg *Config, lang string, out, errOut io.Writer) int {
	_, _ = fmt.Fprintln(out, i18n.TranslateFormat(lang, "agent_status.test_connecting", map[string]string{"server": client.BaseURL}))
	if client.Token == "" {
		_, _ = fmt.Fprintf(errOut, "%s: %s\n", i18n.Translate(lang, "common.error"), i18n.Translate(lang, "agent_status.test_token_required"))
		return 1
	}
	interval, err := collectionInterval(cfg)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, agentInvalidDurationDiagnostic(lang, "collection.interval"))
		return 1
	}
	if err := sendAgentHeartbeat(ctx, client, cfg, interval, processStartedAt, "", "", "", errOut, lang); err != nil {
		return 1
	}
	_, _ = fmt.Fprintln(out, i18n.TranslateFormat(lang, "agent_status.connection_success", map[string]string{"server": client.BaseURL}))
	_, _ = fmt.Fprintln(out, i18n.Translate(lang, "agent_status.authentication_valid"))
	_, _ = fmt.Fprintln(out, i18n.Translate(lang, "agent_status.registered"))
	return 0
}

func heartbeatPayload(cfg *Config, interval time.Duration, uptime float64, updateAvailable, updateRequired string, reportedAddresses ...[]string) map[string]any {
	return heartbeatPayloadWithPublicAddresses(cfg, interval, uptime, updateAvailable, updateRequired, currentAgentPublicAddresses(), reportedAddresses...)
}

func heartbeatPayloadWithPublicAddresses(cfg *Config, interval time.Duration, uptime float64, updateAvailable, updateRequired string, publicAddresses []string, reportedAddresses ...[]string) map[string]any {
	payload := map[string]any{
		"uptime_seconds":   int64(uptime),
		"interval_seconds": durationSeconds(interval),
		"version":          version.Version(),
		"update_available": updateAvailable,
		"update_required":  updateRequired,
		"policy_state":     agentPolicyState(cfg),
	}
	if len(reportedAddresses) > 0 {
		payload["network_addresses"] = reportedAddresses[0]
	} else if addresses, err := currentAgentNetworkAddresses(); err == nil {
		payload["network_addresses"] = addresses
	}
	payload["public_addresses"] = publicAddresses
	if cfg != nil && cfg.Auth.InstructionPrivateKey != "" {
		privateKey, err := decodeAgentInstructionPrivateKey(cfg.Auth.InstructionPrivateKey)
		if err != nil {
			return payload
		}
		if publicKey, err := security.AgentEncryptionPublicKey(privateKey); err == nil {
			payload["instruction_public_key"] = base64.RawURLEncoding.EncodeToString(publicKey)
		}
	}
	return payload
}

func agentConnectedMessage(lang, server, name string) string {
	return i18n.TranslateFormat(lang, "agent_status.connected_to_server", map[string]string{
		"server": server,
		"name":   name,
	})
}

func agentClusterDiscoveryWarning(lang string, err error) string {
	return i18n.TranslateFormat(lang, "agent_status.cluster_discovery_warning", map[string]string{"error": err.Error()})
}

func agentRegistrationFailoverError(lang string, registrationErr, failoverErr error) string {
	return i18n.TranslateFormat(lang, "agent_status.registration_failover_error", map[string]string{
		"registration_error": registrationErr.Error(),
		"failover_error":     failoverErr.Error(),
	})
}

func agentRegistrationRetryError(lang string, err error) string {
	return i18n.TranslateFormat(lang, "agent_status.registration_retry_error", map[string]string{"error": err.Error()})
}

func agentRuntimeDiagnostic(lang, key string, err error) string {
	return i18n.TranslateFormat(lang, "agent_status."+key, map[string]string{"error": err.Error()})
}

func agentInvalidDurationDiagnostic(lang, setting string) string {
	return i18n.TranslateFormat(lang, "agent_status.startup_invalid_duration", map[string]string{"setting": setting})
}

func agentRuntimeZoneDiagnostic(lang string, zoneID int64, err error) string {
	return i18n.TranslateFormat(lang, "agent_status.dns_zone_refresh_warning", map[string]string{
		"zone_id": strconv.FormatInt(zoneID, 10),
		"error":   err.Error(),
	})
}

func agentInstructionPrivateKey(cfg *Config) ([]byte, error) {
	if cfg == nil {
		return nil, errors.New("agent instruction encryption configuration is unavailable")
	}
	if cfg.Auth.InstructionPrivateKey == "" {
		privateKey, _, err := security.GenerateAgentEncryptionKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generate agent instruction encryption key: %w", err)
		}
		cfg.Auth.InstructionPrivateKey = base64.RawURLEncoding.EncodeToString(privateKey)
		return privateKey, nil
	}
	return decodeAgentInstructionPrivateKey(cfg.Auth.InstructionPrivateKey)
}

func decodeAgentInstructionPrivateKey(encoded string) ([]byte, error) {
	privateKey, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(privateKey) != 32 {
		return nil, errors.New("agent instruction encryption key is invalid")
	}
	if _, err := security.AgentEncryptionPublicKey(privateKey); err != nil {
		return nil, errors.New("agent instruction encryption key is invalid")
	}
	return privateKey, nil
}

func agentPolicyState(cfg *Config) string {
	if cfg == nil {
		return "key_unknown"
	}
	for kid, encoded := range cfg.Auth.TrustedSigningKeys {
		key, err := base64.RawURLEncoding.DecodeString(encoded)
		if err == nil && len(key) == 32 && kid == security.AgentSigningKeyID(key) {
			return "ok"
		}
	}
	return "key_unknown"
}

var processStartedAt = time.Now()

func agentStartTime() time.Time { return processStartedAt }

func runAgent(ctx context.Context, client *HTTPClient, cfg *Config, appMode mode.State, lang string, forceColor *bool, cfgPath, dataDir string,
	relaySockets agentDHCPRelaySockets, relayBindErrors []error, output, errOutput io.Writer) int {
	pidPath := filepath.Join(dataDir, "redxt-agent.pid")
	if runtime.GOOS != "windows" && !pidfile.IsContainer() {
		if err := paths.EnsurePIDFile(pidPath, paths.DirMode()); err != nil {
			_, _ = fmt.Fprintf(errOutput, "%s\n", i18n.TranslateFormat(lang, "agent_status.startup_prepare_pid_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		if err := pidfile.WriteAs(pidPath, "redxt-agent"); err != nil {
			_, _ = fmt.Fprintf(errOutput, "%s\n", i18n.TranslateFormat(lang, "agent_status.startup_pid_failed", map[string]string{"error": err.Error()}))
			return 1
		}
		defer func() { _ = pidfile.Remove(pidPath) }()
	}
	completePendingAgentUpdate(dataDir, errOutput)
	if client.BaseURL == "" {
		_, _ = fmt.Fprintln(errOutput, i18n.Translate(lang, "agent_status.startup_no_server"))
		return 1
	}
	if client.Token == "" {
		_, _ = fmt.Fprintln(errOutput, i18n.Translate(lang, "agent_status.startup_no_token"))
		return 1
	}
	timeout, err := time.ParseDuration(cfg.Server.Timeout)
	if err != nil || timeout <= 0 {
		_, _ = fmt.Fprintln(errOutput, i18n.TranslateFormat(lang, "agent_status.startup_invalid_timeout", map[string]string{"value": cfg.Server.Timeout}))
		return 1
	}
	client.client.Timeout = timeout
	interval, err := collectionInterval(cfg)
	if err != nil {
		_, _ = fmt.Fprintln(errOutput, i18n.Translate(lang, "agent_status.startup_invalid_interval"))
		return 1
	}
	banner.Print(agentStartupBanner(BinaryName(), client, cfg, appMode, lang, forceColor, output))
	if err := refreshAgentCluster(client, cfg, cfgPath); err != nil {
		_, _ = fmt.Fprintln(errOutput, agentClusterDiscoveryWarning(lang, err))
	}
	if err := registerAgent(ctx, client, cfg, cfgPath); err != nil {
		if failoverErr := failoverAgent(ctx, client, cfg, cfgPath); failoverErr != nil {
			_, _ = fmt.Fprintln(errOutput, agentRegistrationFailoverError(lang, err, failoverErr))
			return 1
		}
		if retryErr := registerAgent(ctx, client, cfg, cfgPath); retryErr != nil {
			_, _ = fmt.Fprintln(errOutput, agentRegistrationRetryError(lang, retryErr))
			return 1
		}
	}
	for _, bindErr := range relayBindErrors {
		_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "runtime_warning", bindErr))
	}
	var relayListener *agentDHCPRelayListener
	if relaySockets.v4 != nil || relaySockets.v6 != nil {
		upstreamV4, upstreamV6, upstreamErrors := resolveAgentDHCPRelayUpstreams(ctx, client.BaseURL, nil)
		for _, upstreamErr := range upstreamErrors {
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "runtime_warning", upstreamErr))
		}
		var err error
		relayListener, err = startAgentDHCPRelayListener(ctx, relaySockets.v4, relaySockets.v6,
			upstreamV4, upstreamV6, cfg.Identity.AgentID, nil, func(relayErr error) {
				_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "runtime_warning", relayErr))
			})
		if err != nil {
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "relay_listener_start_warning", err))
		} else if len(cfg.DHCPRelay) > 0 {
			if err := relayListener.SetAssignments(cfg.DHCPRelay); err != nil {
				_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "relay_assignments_apply_warning", err))
			}
		}
	}
	if relayListener != nil {
		defer func() {
			if err := relayListener.Close(); err != nil {
				_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "relay_listener_stop_warning", err))
			}
		}()
	}
	if err := initializeAgentRuntimeStatus(dataDir, cfg, client.BaseURL, time.Now()); err != nil {
		_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "runtime_status_save_warning", err))
	}
	var dnsStore *agentDNSStore
	if _, err := pollAgentPolicy(ctx, client, cfg, cfgPath, cfg.LastPolicySequence, relayListener); err != nil {
		_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "policy_poll_warning", err))
	}
	relayReady := agentDHCPRelayAssignmentsReady(cfg.DHCPRelay, relayListener)
	zoneSyncErr := synchronizeAgentDNS(ctx, &dnsStore, cfg, dataDir)
	if zoneSyncErr != nil {
		_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "dns_zone_sync_warning", zoneSyncErr))
	}
	healthState := newAgentHealthState(cfg)
	healthState.setZones(zoneSyncErr == nil)
	healthState.setDHCPEnabled(len(cfg.DHCPRelay) > 0, relayReady)
	if dnsStore != nil {
		defer func() {
			if err := dnsStore.db.Close(); err != nil {
				_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "dns_database_close_warning", err))
			}
		}()
	}
	var dnsService *reddns.Service
	var dnsServiceErrors <-chan error
	var dnsNotifyEvents <-chan int64
	if dnsStore != nil {
		dnsNotifyEvents = dnsStore.notifyQueue
	}
	if err := ensureAgentDNSListener(dnsStore, cfg, &relaySockets, &dnsService); err != nil {
		_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "dns_listener_start_warning", err))
	} else if dnsService != nil {
		healthState.setDNS(true, zoneSyncErr == nil)
		dnsServiceErrors = dnsService.Errors
		defer func() {
			if err := dnsService.Shutdown(); err != nil {
				_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "dns_listener_stop_warning", err))
			}
		}()
	}
	var encryptedDNS *agentEncryptedDNS
	var dotServiceErrors <-chan error
	var doqServiceErrors <-chan error
	if dnsStore != nil && (cfg.DNS.DoT.Enabled || cfg.DNS.DoQ.Enabled) {
		started, startErr := startAgentEncryptedDNS(cfg, cfgPath, &relaySockets, dnsStore)
		if startErr != nil {
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "dns_listener_start_warning", startErr))
			healthState.setDNS(false, zoneSyncErr == nil)
		} else {
			encryptedDNS = started
			if encryptedDNS != nil && encryptedDNS.dot != nil {
				dotServiceErrors = encryptedDNS.dot.Errors
			}
			if encryptedDNS != nil && encryptedDNS.doq != nil {
				doqServiceErrors = encryptedDNS.doq.Errors
			}
		}
	}
	if encryptedDNS != nil {
		defer func() {
			if err := encryptedDNS.shutdown(); err != nil {
				_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "dns_listener_stop_warning", err))
			}
		}()
	}
	buffer, err := openMetricBuffer(dataDir, cfg.Collection.BufferSize)
	if err != nil {
		_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "metric_buffer_open_error", err))
		return 1
	}
	healthState.setDatabase(true)
	var healthService *agentHealthService
	var healthServiceErrors <-chan error
	if relaySockets.http != nil {
		listener := relaySockets.http
		relaySockets.http = nil
		started, startErr := startAgentHealthService(listener, cfg, appMode, healthState)
		if startErr != nil {
			_ = listener.Close()
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "health_listener_start_warning", startErr))
		} else {
			healthService = started
			healthServiceErrors = started.errors
			defer func() {
				if err := healthService.Shutdown(); err != nil {
					_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "health_listener_stop_warning", err))
				}
			}()
		}
	}
	updateState := agentUpdateState{current: version.Version()}
	if state, err := checkAgentUpdate(client); err != nil {
		writeAgentUpdateWarning(client, errOutput, "check_failed", map[string]string{"error": err.Error()})
	} else {
		updateState = state
	}
	updateAvailable := ""
	if updateState.available {
		updateAvailable = updateState.release.Version
	}
	updateRequired := updateState.required
	updateRequiredVersion := ""
	if updateRequired {
		updateRequiredVersion = updateState.discovery.AgentMinVersion
		agentUpdateEvent(errOutput, "agent.update_forced", updateState.current, updateState.discovery.AgentMinVersion)
	}
	if cfg.Update.Auto && updateState.available {
		if err := flushMetricBuffer(ctx, client, cfg, buffer, errOutput, lang); err != nil {
			return 1
		}
		if code := installAgentState(client, updateState, errOutput, dataDir); code == 75 {
			return code
		}
	}
	_, _ = fmt.Fprintln(output, agentConnectedMessage(lang, client.BaseURL, cfg.Identity.DisplayName))
	healthEvery, err := parsePositiveDuration(cfg.Health.Interval, "health.interval")
	if err != nil {
		_, _ = fmt.Fprintln(errOutput, agentInvalidDurationDiagnostic(lang, "health.interval"))
		return 1
	}
	updateEvery, err := parsePositiveDuration(cfg.Update.CheckInterval, "update.check_interval")
	if err != nil {
		_, _ = fmt.Fprintln(errOutput, agentInvalidDurationDiagnostic(lang, "update.check_interval"))
		return 1
	}
	collectTicker := time.NewTicker(interval)
	defer collectTicker.Stop()
	healthTicker := time.NewTicker(healthEvery)
	defer healthTicker.Stop()
	updateTicker := time.NewTicker(updateEvery)
	defer updateTicker.Stop()
	if cfg.Collection.Enabled && !updateRequired {
		collectAndSend(ctx, client, cfg, buffer, interval, errOutput, lang)
	}
	if cfg.Health.Enabled {
		_ = sendAgentHeartbeat(ctx, client, cfg, interval, processStartedAt, updateAvailable, updateRequiredVersion, dataDir, errOutput, lang)
	}
	for {
		select {
		case <-ctx.Done():
			_ = flushMetricBuffer(ctx, client, cfg, buffer, errOutput, lang)
			return 0
		case listenerErr := <-dnsServiceErrors:
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "dns_listener_failed_warning", listenerErr))
			healthState.setDNS(false, false)
			dnsServiceErrors = nil
		case listenerErr := <-dotServiceErrors:
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "dns_listener_failed_warning", listenerErr))
			healthState.setDNS(false, false)
			dotServiceErrors = nil
		case listenerErr := <-doqServiceErrors:
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "dns_listener_failed_warning", listenerErr))
			healthState.setDNS(false, false)
			doqServiceErrors = nil
		case listenerErr := <-healthServiceErrors:
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "health_listener_failed_warning", listenerErr))
			healthServiceErrors = nil
		case zoneID := <-dnsNotifyEvents:
			if err := syncAgentSecondaryZones(ctx, dnsStore, cfg, cfg.DNSZones, zoneID); err != nil {
				_, _ = fmt.Fprintln(errOutput, agentRuntimeZoneDiagnostic(lang, zoneID, err))
			}
		case <-collectTicker.C:
			if cfg.Collection.Enabled && !updateRequired {
				collectAndSend(ctx, client, cfg, buffer, interval, errOutput, lang)
			}
		case <-healthTicker.C:
			if _, err := pollAgentPolicy(ctx, client, cfg, cfgPath, cfg.LastPolicySequence, relayListener); err != nil {
				_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "policy_poll_warning", err))
			}
			healthState.setDHCPEnabled(len(cfg.DHCPRelay) > 0,
				agentDHCPRelayAssignmentsReady(cfg.DHCPRelay, relayListener))
			if err := synchronizeAgentDNS(ctx, &dnsStore, cfg, dataDir); err != nil {
				healthState.setZones(false)
				_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "dns_zone_sync_warning", err))
			} else {
				healthState.setZones(true)
			}
			var heartbeatErr error
			if cfg.Health.Enabled {
				heartbeatErr = sendAgentHeartbeat(ctx, client, cfg, interval, processStartedAt, updateAvailable, updateRequiredVersion, dataDir, errOutput, lang)
			}
			clusterErr := refreshAgentCluster(client, cfg, cfgPath)
			if heartbeatErr != nil || clusterErr != nil {
				if err := refreshAgentClusterWithFailover(ctx, client, cfg, cfgPath); err != nil {
					_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "cluster_refresh_warning", err))
				} else if heartbeatErr != nil {
					_ = sendAgentHeartbeat(ctx, client, cfg, interval, processStartedAt, updateAvailable, updateRequiredVersion, dataDir, errOutput, lang)
				}
			}
			if relayListener != nil {
				refreshAgentDHCPRelayUpstreams(ctx, relayListener, client.BaseURL, cfg.DHCPRelay, errOutput, lang)
			}
		case <-updateTicker.C:
			if state, err := checkAgentUpdate(client); err == nil {
				updateState = state
				updateAvailable = ""
				if state.available {
					updateAvailable = state.release.Version
				}
				updateRequired = state.required
				updateRequiredVersion = ""
				if updateRequired {
					updateRequiredVersion = state.discovery.AgentMinVersion
					agentUpdateEvent(errOutput, "agent.update_forced", state.current, state.discovery.AgentMinVersion)
				}
			} else {
				writeAgentUpdateWarning(client, errOutput, "check_failed", map[string]string{"error": err.Error()})
			}
			if cfg.Update.Auto && updateState.available {
				if err := flushMetricBuffer(ctx, client, cfg, buffer, errOutput, lang); err != nil {
					continue
				}
				code := installAgentState(client, updateState, errOutput, dataDir)
				if code == 75 {
					return 75
				}
			}
			if cfg.Health.Enabled {
				_ = sendAgentHeartbeat(ctx, client, cfg, interval, processStartedAt, updateAvailable, updateRequiredVersion, dataDir, errOutput, lang)
			}
		}
	}
}

type agentPolicyPayload struct {
	AgentID   string          `json:"agent_id"`
	Sequence  uint64          `json:"seq"`
	IssuedAt  string          `json:"issued_at"`
	ExpiresAt string          `json:"expires_at"`
	Type      string          `json:"type"`
	Body      json.RawMessage `json:"body"`
}

func pollAgentPolicy(ctx context.Context, client *HTTPClient, cfg *Config, cfgPath string, afterSeq uint64,
	relayListeners ...*agentDHCPRelayListener) ([]json.RawMessage, error) {
	base, err := agentAPIBase(cfg, client.Token)
	if err != nil {
		return nil, err
	}
	path := base + "/policy?after_seq=" + strconv.FormatUint(afterSeq, 10)
	var envelope agentAPIEnvelope
	response, err := client.Get(path, &envelope)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || !envelope.OK {
		return nil, fmt.Errorf("server returned HTTP %d (%s)", response.StatusCode, envelope.Error)
	}
	var instructions []json.RawMessage
	if err := json.Unmarshal(envelope.Data, &instructions); err != nil {
		return nil, fmt.Errorf("decode agent instructions: %w", err)
	}
	for _, raw := range instructions {
		var signed security.SignedAgentInstruction
		if err := json.Unmarshal(raw, &signed); err != nil {
			return nil, fmt.Errorf("decode signed agent instruction: %w", err)
		}
		payloadBytes, err := security.VerifyAgentInstruction(signed, cfg.Auth.TrustedSigningKeys)
		if err != nil {
			return nil, err
		}
		var payload agentPolicyPayload
		if err := decodeAgentPolicyBody(payloadBytes, &payload); err != nil {
			return nil, fmt.Errorf("decode agent instruction payload: %w", err)
		}
		if payload.AgentID != cfg.Identity.AgentID {
			return nil, fmt.Errorf("agent instruction verification failed: agent_id")
		}
		issued, issuedErr := time.Parse(time.RFC3339, payload.IssuedAt)
		expires, expiresErr := time.Parse(time.RFC3339, payload.ExpiresAt)
		now := time.Now().UTC()
		if issuedErr != nil || expiresErr != nil || !strings.HasSuffix(payload.IssuedAt, "Z") || !strings.HasSuffix(payload.ExpiresAt, "Z") || issued.After(now.Add(5*time.Minute)) || now.After(expires.Add(5*time.Minute)) || !expires.After(issued) {
			return nil, fmt.Errorf("agent instruction verification failed: validity window")
		}
		if payload.Sequence <= cfg.LastPolicySequence {
			return nil, fmt.Errorf("agent instruction verification failed: sequence")
		}
		if err := applyAgentPolicyInstruction(cfg, signed.KeyID, payload, cfgPath, relayListeners...); err != nil {
			return nil, err
		}
	}
	kid := response.Header.Get("X-Redxt-Agent-Signing-Key-ID")
	encodedPublicKey := response.Header.Get("X-Redxt-Agent-Signing-Public-Key")
	publicKey, keyErr := base64.RawURLEncoding.DecodeString(encodedPublicKey)
	if kid == "" || keyErr != nil || len(publicKey) != 32 || kid != security.AgentSigningKeyID(publicKey) || cfg.Auth.TrustedSigningKeys[kid] != encodedPublicKey {
		return nil, fmt.Errorf("server signing key is unknown or changed")
	}
	return instructions, nil
}

func applyAgentPolicyInstruction(cfg *Config, signingKeyID string, payload agentPolicyPayload, cfgPath string,
	relayListeners ...*agentDHCPRelayListener) error {
	next := *cfg
	var listener *agentDHCPRelayListener
	var priorAssignments []DHCPRelayAssignment
	listenerUpdated := false
	next.Auth.TrustedSigningKeys = make(map[string]string, len(cfg.Auth.TrustedSigningKeys))
	for kid, publicKey := range cfg.Auth.TrustedSigningKeys {
		next.Auth.TrustedSigningKeys[kid] = publicKey
	}
	switch payload.Type {
	case "key_rollover":
		var body struct {
			KeyID     string `json:"kid"`
			PublicKey string `json:"public_key"`
		}
		if decodeAgentPolicyBody(payload.Body, &body) != nil {
			return fmt.Errorf("agent instruction verification failed: body")
		}
		publicKey, err := base64.RawURLEncoding.DecodeString(body.PublicKey)
		if err != nil || len(publicKey) != 32 || body.KeyID != security.AgentSigningKeyID(publicKey) || body.KeyID == signingKeyID {
			return fmt.Errorf("agent instruction verification failed: body")
		}
		next.Auth.TrustedSigningKeys[body.KeyID] = body.PublicKey
	case "key_revoke":
		var body struct {
			KeyID string `json:"kid"`
		}
		if decodeAgentPolicyBody(payload.Body, &body) != nil || body.KeyID == "" || body.KeyID == signingKeyID {
			return fmt.Errorf("agent instruction verification failed: body")
		}
		if _, ok := next.Auth.TrustedSigningKeys[body.KeyID]; !ok {
			return fmt.Errorf("agent instruction verification failed: body")
		}
		delete(next.Auth.TrustedSigningKeys, body.KeyID)
	case "dhcp.relay":
		assignments, err := decodeAgentDHCPRelayPolicy(payload.Body)
		if err != nil || validateAgentDHCPRelayInterfaces(assignments) != nil {
			return fmt.Errorf("agent instruction verification failed: body")
		}
		if len(relayListeners) > 0 {
			listener = relayListeners[0]
			if listener == nil {
				if len(assignments) > 0 {
					return fmt.Errorf("agent DHCP relay sockets are unavailable")
				}
			} else {
				priorAssignments = listener.assignmentSnapshot()
				if err := listener.SetAssignments(assignments); err != nil {
					return fmt.Errorf("apply agent DHCP relay policy: %w", err)
				}
				listenerUpdated = true
			}
		}
		next.DHCPRelay = assignments
	case "dns.zone_assignment":
		assignments, err := decodeAgentDNSZonePolicy(payload.Body, cfg.Identity.AgentID, cfg.Auth.InstructionPrivateKey)
		if err != nil {
			return fmt.Errorf("agent instruction verification failed: body")
		}
		next.DNSZones = assignments
	default:
		return fmt.Errorf("agent instruction verification failed: type")
	}
	next.LastPolicySequence = payload.Sequence
	if err := SaveConfig(cfgPath, &next); err != nil {
		if listenerUpdated {
			if restoreErr := listener.SetAssignments(priorAssignments); restoreErr != nil {
				return fmt.Errorf("persist agent policy state: %w (restore relay assignments: %v)", err, restoreErr)
			}
		}
		return fmt.Errorf("persist agent policy state: %w", err)
	}
	cfg.Auth.TrustedSigningKeys = next.Auth.TrustedSigningKeys
	cfg.DHCPRelay = next.DHCPRelay
	cfg.DNSZones = next.DNSZones
	cfg.LastPolicySequence = next.LastPolicySequence
	return nil
}

func refreshAgentDHCPRelayUpstreams(ctx context.Context, listener *agentDHCPRelayListener, primary string,
	assignments []DHCPRelayAssignment, output io.Writer, lang string) {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	upstreamV4, upstreamV6, errs := resolveAgentDHCPRelayUpstreams(lookupCtx, primary, nil)
	if err := listener.SetUpstreams(upstreamV4, upstreamV6); err != nil {
		_, _ = fmt.Fprintln(output, agentRuntimeDiagnostic(lang, "relay_primary_refresh_warning", err))
	}
	if err := listener.SetAssignments(assignments); err != nil {
		_, _ = fmt.Fprintln(output, agentRuntimeDiagnostic(lang, "relay_assignments_refresh_warning", err))
	}
	for _, err := range errs {
		_, _ = fmt.Fprintln(output, agentRuntimeDiagnostic(lang, "runtime_warning", err))
	}
}

func decodeAgentPolicyBody(body json.RawMessage, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("agent policy body contains trailing data")
	}
	return nil
}

func agentStartupBanner(name string, client *HTTPClient, cfg *Config, appMode mode.State, lang string, forceColor *bool, out io.Writer) banner.Banner {
	t := func(key string) string { return i18n.Translate(lang, key) }
	hostname := strings.TrimSpace(cfg.Identity.Hostname)
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	modeLine := t("agent_status.banner_mode") + ": " + appMode.GetAppModeString()
	groups := [][]banner.Line{
		{{Plain: name + " · " + version.Version(), Fancy: "🚀 " + name + " · 📦 " + version.Version()}},
		{{Icon: appMode.Icon(), Plain: modeLine}},
	}
	identityLines := make([]banner.Line, 0, 4)
	if runningAs := currentAgentUserGroup(); runningAs != "" {
		identityLines = append(identityLines, banner.Line{Icon: "👤", Plain: t("agent_status.banner_running_as") + ": " + runningAs})
	}
	identityLines = append(identityLines, banner.Line{Icon: "📡", Plain: t("agent_status.banner_server") + ": " + client.BaseURL})
	if hostname != "" {
		identityLines = append(identityLines, banner.Line{Icon: "🏷️", Plain: t("agent_status.banner_hostname") + ": " + hostname})
	}
	if len(cfg.Identity.Tags) > 0 {
		identityLines = append(identityLines, banner.Line{Icon: "🏷️", Plain: t("agent_status.banner_tags") + ": " + strings.Join(cfg.Identity.Tags, ", ")})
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
	connectionLine := t("agent_status.banner_waiting")
	connectionIcon := "⏳"
	if client.BaseURL != "" {
		connectionLine = t("agent_status.banner_connected")
		connectionIcon = "✅"
	}
	groups = append(groups, []banner.Line{
		{Icon: connectionIcon, Plain: connectionLine},
		{Icon: "✅", Plain: t("agent_status.banner_started") + " " + started},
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

func currentAgentUserGroup() string {
	current, err := osuser.Current()
	if err != nil || strings.TrimSpace(current.Username) == "" {
		return ""
	}
	group, err := osuser.LookupGroupId(current.Gid)
	if err != nil || strings.TrimSpace(group.Name) == "" {
		return current.Username
	}
	return current.Username + " " + group.Name
}

func collectAndSend(ctx context.Context, client *HTTPClient, cfg *Config, buffer *metricBuffer, interval time.Duration, errOutput io.Writer, lang string) {
	collectCtx, cancel := context.WithTimeout(ctx, interval)
	sample, err := collectAgentSample(collectCtx)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "metric_collect_warning", err))
		return
	}
	if err := buffer.add(sample); err != nil {
		_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "metric_buffer_persist_warning", err))
		return
	}
	_ = flushMetricBuffer(ctx, client, cfg, buffer, errOutput, lang)
}

func flushMetricBuffer(ctx context.Context, client *HTTPClient, cfg *Config, buffer *metricBuffer, errOutput io.Writer, lang string) error {
	limit := cfg.Collection.BatchSize
	if limit < 1 {
		return fmt.Errorf("collection.batch_size must be greater than zero")
	}
	if limit > maxAgentReportSamples {
		limit = maxAgentReportSamples
	}
	base, err := agentAPIBase(cfg, client.Token)
	if err != nil {
		return err
	}
	sent := false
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
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "metric_buffer_send_warning", err))
			return err
		}
		if err := buffer.remove(count); err != nil {
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "metric_buffer_update_error", err))
			return err
		}
		sent = true
	}
	if sent {
		interval, err := collectionInterval(cfg)
		if err != nil {
			return err
		}
		dataDir := filepath.Dir(filepath.Dir(buffer.path))
		if err := recordAgentReport(dataDir, time.Now(), interval); err != nil {
			_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "report_status_save_warning", err))
		}
	}
	return nil
}

func sendAgentHeartbeat(ctx context.Context, client *HTTPClient, cfg *Config, interval time.Duration, started time.Time, updateAvailable, updateRequired, dataDir string, errOutput io.Writer, outputLanguage ...string) error {
	lang := "en"
	if len(outputLanguage) > 0 {
		lang = outputLanguage[0]
	}
	base, err := agentAPIBase(cfg, client.Token)
	if err != nil {
		return err
	}
	var envelope agentAPIEnvelope
	response, err := client.PostJSON(ctx, base+"/heartbeat", heartbeatPayload(cfg, interval, time.Since(started).Seconds(), updateAvailable, updateRequired), &envelope)
	if err == nil && response.StatusCode == http.StatusOK && envelope.OK {
		if dataDir != "" {
			if statusErr := recordAgentHeartbeat(dataDir, client.BaseURL, time.Now()); statusErr != nil {
				_, _ = fmt.Fprintln(errOutput, agentRuntimeDiagnostic(lang, "runtime_status_save_warning", statusErr))
			}
		}
		return nil
	}
	if err == nil {
		err = fmt.Errorf("server returned HTTP %d (%s)", response.StatusCode, envelope.Error)
	}
	_, _ = fmt.Fprintf(errOutput, "%s\n", i18n.TranslateFormat(lang, "agent_status.heartbeat_warning", map[string]string{"error": err.Error()}))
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
	if primary != "" && primary != client.BaseURL {
		probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		probe := *client
		probe.BaseURL = primary
		var primaryHealth agentHealthResponse
		primaryResponse, probeErr := probe.GetContext(probeCtx, healthPath, &primaryHealth)
		cancel()
		if probeErr != nil || primaryResponse == nil || primaryResponse.StatusCode != http.StatusOK {
			primary = ""
		}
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

func refreshAgentClusterWithFailover(ctx context.Context, client *HTTPClient, cfg *Config, cfgPath string) error {
	refreshErr := refreshAgentCluster(client, cfg, cfgPath)
	if refreshErr == nil {
		return nil
	}
	if err := failoverAgent(ctx, client, cfg, cfgPath); err != nil {
		return fmt.Errorf("refresh cluster: %v; failover: %w", refreshErr, err)
	}
	if err := refreshAgentCluster(client, cfg, cfgPath); err != nil {
		return fmt.Errorf("refresh cluster after failover: %w", err)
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
