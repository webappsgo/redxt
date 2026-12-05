package main

import (
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/common/banner"
	"github.com/webappsgo/redxt/src/mode"
)

func TestAgentStartupBannerLinesAndSmallLayout(t *testing.T) {
	t.Setenv("TZ", "UTC")
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "edge-01.example.test"
	cfg.Identity.Tags = []string{"production", "web-tier"}
	client := NewHTTPClient("https://server.example.test", "never-render-this")
	started := agentStartTime()
	b := agentStartupBanner("renamed-agent", client, cfg, mode.State{Mode: mode.Development}, nil, nil)
	if !strings.Contains(b.Groups[0][0].Plain, "renamed-agent · ") {
		t.Fatalf("banner header does not use the executable name: %+v", b.Groups[0][0])
	}
	if !strings.Contains(b.Groups[2][0].Plain, "Server: https://server.example.test") || !strings.Contains(b.Groups[2][1].Plain, "Hostname: edge-01.example.test") || !strings.Contains(b.Groups[2][2].Plain, "Tags: production, web-tier") {
		t.Fatalf("banner identity lines are incomplete: %+v", b.Groups[2])
	}
	if !strings.Contains(b.Groups[3][0].Plain, "Waiting for server (retrying)") {
		t.Fatalf("banner did not report the immediate connection state: %+v", b.Groups[3])
	}
	if _, err := time.Parse("January 02, 2006 at 15:04:05 MST", strings.TrimPrefix(b.Groups[3][1].Plain, "Agent started on ")); err != nil {
		t.Fatalf("agent start time is not formatted per contract: %q (start=%s)", b.Groups[3][1].Plain, started)
	}
	if got := banner.RenderAtWidth(b, 39, false, false); !strings.Contains(got, "renamed-agent edge-01.example.test → https://server.example.test") {
		t.Fatalf("small layout = %q", got)
	}
	if strings.Contains(strings.Join([]string{b.Groups[0][0].Plain, b.Groups[2][0].Plain}, "\n"), "never-render-this") {
		t.Fatal("agent token entered the banner")
	}
}

func TestAgentModeStatePrecedence(t *testing.T) {
	t.Setenv("DEBUG", "")
	t.Setenv("MODE", "development")
	state := agentModeState(&Options{}, &Config{Mode: "production"})
	if state.Mode != mode.Development || state.Debug {
		t.Fatalf("agentModeState() = %+v, want development without debugging", state)
	}
	debugOff := &Options{Mode: "debug", DebugSet: true}
	state = agentModeState(debugOff, &Config{Debug: true})
	if state.Mode != mode.Debug || state.Debug {
		t.Fatalf("explicit debug-off state = %+v, want debug with debugging off", state)
	}
}
