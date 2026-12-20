package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/paths"
)

const agentStatusFilename = "status.json"

type agentRuntimeStatus struct {
	Hostname        string    `json:"hostname"`
	Server          string    `json:"server"`
	ConnectedAt     time.Time `json:"connected_at"`
	LastHeartbeatAt time.Time `json:"last_heartbeat_at"`
	LastReportAt    time.Time `json:"last_report_at"`
	NextReportAt    time.Time `json:"next_report_at"`
}

func agentStatusPath(dataDir string) string {
	return filepath.Join(dataDir, "agent", agentStatusFilename)
}

func readAgentRuntimeStatus(dataDir string) (agentRuntimeStatus, error) {
	path := agentStatusPath(dataDir)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return agentRuntimeStatus{}, nil
	}
	if err != nil {
		return agentRuntimeStatus{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return agentRuntimeStatus{}, fmt.Errorf("agent status path is not a regular file")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return agentRuntimeStatus{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return agentRuntimeStatus{}, err
	}
	var status agentRuntimeStatus
	if err := json.Unmarshal(data, &status); err != nil {
		return agentRuntimeStatus{}, fmt.Errorf("decode agent status: %w", err)
	}
	return status, nil
}

func writeAgentRuntimeStatus(dataDir string, status agentRuntimeStatus) error {
	dir := filepath.Join(dataDir, "agent")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("agent status directory is not a directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	path := agentStatusPath(dataDir)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("agent status path is not a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := json.Marshal(status)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".agent-status-*.tmp")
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
	return replaceBufferFile(tmpPath, path)
}

func initializeAgentRuntimeStatus(dataDir string, cfg *Config, server string, now time.Time) error {
	hostname := strings.TrimSpace(cfg.Identity.Hostname)
	if hostname == "" {
		var err error
		hostname, err = os.Hostname()
		if err != nil {
			return fmt.Errorf("detect agent hostname: %w", err)
		}
	}
	interval, err := time.ParseDuration(cfg.Collection.Interval)
	if err != nil || interval <= 0 {
		interval = time.Minute
	}
	status := agentRuntimeStatus{
		Hostname:    hostname,
		Server:      server,
		ConnectedAt: now.UTC(),
	}
	if cfg.Collection.Enabled {
		status.NextReportAt = now.Add(interval).UTC()
	}
	return writeAgentRuntimeStatus(dataDir, status)
}

func recordAgentHeartbeat(dataDir, server string, now time.Time) error {
	status, err := readAgentRuntimeStatus(dataDir)
	if err != nil {
		return err
	}
	if server != "" {
		status.Server = server
	}
	if status.ConnectedAt.IsZero() {
		status.ConnectedAt = now.UTC()
	}
	status.LastHeartbeatAt = now.UTC()
	return writeAgentRuntimeStatus(dataDir, status)
}

func recordAgentReport(dataDir string, now time.Time, interval time.Duration) error {
	status, err := readAgentRuntimeStatus(dataDir)
	if err != nil {
		return err
	}
	status.LastReportAt = now.UTC()
	status.NextReportAt = now.Add(interval).UTC()
	return writeAgentRuntimeStatus(dataDir, status)
}

func RunAgentDetailStatus(cfg *Config, dataDir, serverOverride, lang string, out, errOut io.Writer) int {
	status, err := readAgentRuntimeStatus(dataDir)
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "%s: %s\n", i18n.Translate(lang, "common.error"), i18n.TranslateFormat(lang, "agent_status.read_error", map[string]string{"error": err.Error()}))
		return 1
	}
	if hostname := strings.TrimSpace(cfg.Identity.Hostname); hostname != "" {
		status.Hostname = hostname
	}
	if status.Hostname == "" {
		status.Hostname, _ = os.Hostname()
	}
	if strings.TrimSpace(serverOverride) != "" {
		status.Server = strings.TrimSpace(serverOverride)
	} else if status.Server == "" {
		status.Server = strings.TrimSpace(cfg.Server.Primary)
	}
	interval, err := time.ParseDuration(cfg.Health.Interval)
	if err != nil || interval <= 0 {
		interval = 30 * time.Second
	}
	now := time.Now()
	connected := !status.LastHeartbeatAt.IsZero() && now.Sub(status.LastHeartbeatAt) <= 2*interval

	_, _ = fmt.Fprintf(out, "%s: %s-agent %s\n", i18n.Translate(lang, "agent_status.agent"), paths.ProjectName(), version.Version())
	_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "agent_status.hostname"), status.Hostname)
	_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "agent_status.server"), status.Server)
	if connected {
		connectedFor := now.Sub(status.ConnectedAt)
		if connectedFor < 0 {
			connectedFor = 0
		}
		_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "agent_status.status"), i18n.TranslateFormat(lang, "agent_status.connected", map[string]string{"duration": connectedFor.Round(time.Second).String()}))
	} else {
		_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "agent_status.status"), i18n.Translate(lang, "agent_status.disconnected"))
	}
	_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "agent_status.last_report"), formatAgentStatusTime(lang, status.LastReportAt))
	_, _ = fmt.Fprintf(out, "%s: %s\n", i18n.Translate(lang, "agent_status.next_report"), formatAgentStatusTime(lang, status.NextReportAt))
	return 0
}

func formatAgentStatusTime(lang string, value time.Time) string {
	if value.IsZero() {
		return i18n.Translate(lang, "agent_status.never")
	}
	return value.Local().Format("2006-01-02 15:04:05")
}
