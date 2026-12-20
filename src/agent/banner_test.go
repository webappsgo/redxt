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
	b := agentStartupBanner("renamed-agent", client, cfg, mode.State{Mode: mode.Development}, "en", nil, nil)
	if !strings.Contains(b.Groups[0][0].Plain, "renamed-agent · ") {
		t.Fatalf("banner header does not use the executable name: %+v", b.Groups[0][0])
	}
	if !strings.Contains(strings.Join(plainBannerLines(b.Groups[2]), "\n"), "server: https://server.example.test") || !strings.Contains(strings.Join(plainBannerLines(b.Groups[2]), "\n"), "hostname: edge-01.example.test") || !strings.Contains(strings.Join(plainBannerLines(b.Groups[2]), "\n"), "tags: production, web-tier") {
		t.Fatalf("banner identity lines are incomplete: %+v", b.Groups[2])
	}
	if !strings.Contains(b.Groups[3][0].Plain, "connected to server") {
		t.Fatalf("banner did not report the immediate connection state: %+v", b.Groups[3])
	}
	if _, err := time.Parse("January 02, 2006 at 15:04:05 MST", strings.TrimPrefix(b.Groups[3][1].Plain, "started on ")); err != nil {
		t.Fatalf("agent start time is not formatted per contract: %q (start=%s)", b.Groups[3][1].Plain, started)
	}
	if got := banner.RenderAtWidth(b, 39, false, false); got != "renamed-agent edge-01.example.test →\nhttps://server.example.test\n" {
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

func plainBannerLines(lines []banner.Line) []string {
	result := make([]string, 0, len(lines))
	for _, line := range lines {
		result = append(result, line.Plain)
	}
	return result
}

func TestAgentStartupBannerUsesRequestedLanguage(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Identity.Hostname = "edge"
	cfg.Identity.Tags = []string{"dns"}
	client := NewHTTPClient("https://server.example.test", "")
	b := agentStartupBanner("redxt-agent", client, cfg, mode.State{Mode: mode.Production}, "ja", nil, nil)
	lines := plainBannerLines(b.Groups[1])
	if len(lines) != 1 || !strings.Contains(lines[0], "モード: production") {
		t.Fatalf("Japanese mode line = %v", lines)
	}
	identity := strings.Join(plainBannerLines(b.Groups[2]), "\n")
	for _, want := range []string{"サーバー: https://server.example.test", "ホスト名: edge", "タグ: dns"} {
		if !strings.Contains(identity, want) {
			t.Errorf("Japanese banner missing %q: %s", want, identity)
		}
	}
	if got := b.Groups[3][0].Plain; got != "サーバーに接続済み" {
		t.Fatalf("Japanese connection line = %q", got)
	}
}
