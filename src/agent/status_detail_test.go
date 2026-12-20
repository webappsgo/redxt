package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunAgentDetailStatusShowsPersistedRuntimeState(t *testing.T) {
	dataDir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "web-server-01"
	cfg.Health.Interval = "30s"
	cfg.Collection.Interval = "1m"
	connectedAt := time.Now().Add(-5 * time.Minute)
	if err := initializeAgentRuntimeStatus(dataDir, cfg, "https://monitor.example.com", connectedAt); err != nil {
		t.Fatalf("initializeAgentRuntimeStatus: %v", err)
	}
	if err := recordAgentHeartbeat(dataDir, "https://monitor.example.com", time.Now()); err != nil {
		t.Fatalf("recordAgentHeartbeat: %v", err)
	}
	lastReport := time.Now().Add(-10 * time.Second)
	if err := recordAgentReport(dataDir, lastReport, time.Minute); err != nil {
		t.Fatalf("recordAgentReport: %v", err)
	}

	var out, errOut bytes.Buffer
	if code := RunAgentDetailStatus(cfg, dataDir, "", "en", &out, &errOut); code != 0 {
		t.Fatalf("RunAgentDetailStatus() = %d (stderr: %s)", code, errOut.String())
	}
	for _, want := range []string{
		"Agent: redxt-agent ",
		"Hostname: web-server-01",
		"Server: https://monitor.example.com",
		"Status: Connected (5m0s)",
		"Last report:",
		"Next report:",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status output missing %q:\n%s", want, out.String())
		}
	}
	if errOut.Len() != 0 {
		t.Fatalf("status wrote unexpected stderr: %s", errOut.String())
	}
	info, err := os.Stat(agentStatusPath(dataDir))
	if err != nil {
		t.Fatalf("stat status file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("status file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestRunAgentDetailStatusWithoutRuntimeState(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "new-agent"
	cfg.Server.Primary = "https://configured.example.com"
	var out, errOut bytes.Buffer
	if code := RunAgentDetailStatus(cfg, t.TempDir(), "", "en", &out, &errOut); code != 0 {
		t.Fatalf("RunAgentDetailStatus() = %d (stderr: %s)", code, errOut.String())
	}
	for _, want := range []string{"Hostname: new-agent", "Server: https://configured.example.com", "Status: Disconnected", "Last report: Never", "Next report: Never"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status output missing %q:\n%s", want, out.String())
		}
	}
}

func TestRunStatusSubcommandUsesLocalStatusWithoutServer(t *testing.T) {
	configDir := t.TempDir()
	dataDir := t.TempDir()
	configData := []byte("identity:\n  hostname: local-agent\nserver:\n  primary: https://offline.example.com\n")
	if err := os.WriteFile(filepath.Join(configDir, "agent.yml"), configData, 0o600); err != nil {
		t.Fatalf("write agent config: %v", err)
	}
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "local-agent"
	connectedAt := time.Now().Add(-time.Minute)
	if err := initializeAgentRuntimeStatus(dataDir, cfg, "https://offline.example.com", connectedAt); err != nil {
		t.Fatalf("initializeAgentRuntimeStatus: %v", err)
	}

	var out, errOut bytes.Buffer
	code := Run([]string{"--config", configDir, "--data", dataDir, "status"}, IO{
		In:  strings.NewReader(""),
		Out: &out,
		Err: &errOut,
	})
	if code != 0 {
		t.Fatalf("Run(status) = %d (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Status: Disconnected") {
		t.Fatalf("Run(status) output = %q, want local disconnected state", out.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("Run(status) wrote unexpected stderr: %s", errOut.String())
	}
}

func TestRunAgentDetailStatusUsesRequestedLanguage(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "local-agent"
	cfg.Server.Primary = "https://offline.example.com"
	var out, errOut bytes.Buffer
	if code := RunAgentDetailStatus(cfg, t.TempDir(), "", "ja", &out, &errOut); code != 0 {
		t.Fatalf("RunAgentDetailStatus() = %d (stderr: %s)", code, errOut.String())
	}
	for _, want := range []string{"エージェント: redxt-agent", "ホスト名: local-agent", "サーバー: https://offline.example.com", "状態: 切断", "前回のレポート: なし"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("Japanese status output missing %q:\n%s", want, out.String())
		}
	}
}
