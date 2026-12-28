package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestRunTUIQuitImmediately(t *testing.T) {
	in := strings.NewReader("quit\n")
	var out, errOut bytes.Buffer

	code := RunTUI(NewHTTPClient("https://server.example.test", ""), in, &out, &errOut)
	if code != 0 {
		t.Fatalf("RunTUI() = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "Interactive mode") {
		t.Error("RunTUI() did not print the menu")
	}
	if strings.Contains(out.String(), "Server: https://server.example.test") {
		t.Error("RunTUI() printed a startup banner; the CLI must open directly into its interface")
	}
}

func TestRunTUIEOFExits(t *testing.T) {
	in := strings.NewReader("")
	var out, errOut bytes.Buffer

	code := RunTUI(NewHTTPClient("", ""), in, &out, &errOut)
	if code != 0 {
		t.Fatalf("RunTUI() = %d, want 0 on EOF", code)
	}
}

func TestRunTUIUnknownChoice(t *testing.T) {
	in := strings.NewReader("bogus\nquit\n")
	var out, errOut bytes.Buffer

	code := RunTUI(NewHTTPClient("", ""), in, &out, &errOut)
	if code != 0 {
		t.Fatalf("RunTUI() = %d, want 0", code)
	}
	if !strings.Contains(strings.ToLower(errOut.String()), "unknown choice") {
		t.Error("RunTUI() should report unknown choices")
	}
}

func TestRunTUIFallbackUsesRequestedLanguage(t *testing.T) {
	client := NewHTTPClient("", "")
	client.Language = "ja"
	var out, errOut bytes.Buffer
	code := RunTUI(client, strings.NewReader("bogus\nquit\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("RunTUI() = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "対話モード") || strings.Contains(out.String(), "Interactive mode") {
		t.Fatalf("stdout = %q, want Japanese TUI menu", out.String())
	}
	if !strings.Contains(errOut.String(), "エラー:") || !strings.Contains(errOut.String(), "選択が不明です") || strings.Contains(errOut.String(), "unknown choice") {
		t.Fatalf("stderr = %q, want Japanese choice error", errOut.String())
	}
}

func TestRunTUIHealthUsesOutputPreferences(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"project":{"name":"redxt"},"status":"healthy","version":"1.0.0","mode":"production","uptime":"1h"}`))
	}))
	defer srv.Close()

	colorOff := false
	emojiOff := false
	var out, errOut bytes.Buffer
	code := RunTUIWithOutputPolicy(NewHTTPClient(srv.URL, ""), strings.NewReader("health\nquit\n"), &out, &errOut, nil, &colorOff, &emojiOff)
	if code != 0 {
		t.Fatalf("RunTUIWithOutputPolicy() = %d, stderr: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Status:   ") || !strings.Contains(out.String(), "Healthy") {
		t.Fatalf("TUI health choice did not render server status: %q", out.String())
	}
}

func TestTUIModelNavigationAndHelp(t *testing.T) {
	model := newTUIModel(NewHTTPClient("https://server.example.test", ""), nil, nil, nil, DefaultConfig().TUI)
	updated, _ := model.updateKey("down")
	model = updated.(tuiModel)
	if model.selected != 1 {
		t.Fatalf("selected action = %d, want 1 after down", model.selected)
	}
	updated, _ = model.updateKey("?")
	model = updated.(tuiModel)
	if model.view != tuiViewHelp || !strings.Contains(model.render(), "Keyboard help") {
		t.Fatalf("help view = %d, rendered %q", model.view, model.render())
	}
}

func TestTUIModelRendersRequestedLanguage(t *testing.T) {
	client := NewHTTPClient("https://server.example.test", "")
	client.Language = "ja"
	model := newTUIModel(client, nil, nil, nil, DefaultConfig().TUI)
	model.width, model.height = 100, 30
	if rendered := model.render(); !strings.Contains(rendered, "操作") || !strings.Contains(rendered, "サーバーの状態を確認") || strings.Contains(rendered, "Actions") {
		t.Fatalf("rendered TUI = %q, want Japanese actions", rendered)
	}
	model.view = tuiViewHelp
	if rendered := model.render(); !strings.Contains(rendered, "キーボード操作") || strings.Contains(rendered, "Keyboard help") {
		t.Fatalf("rendered help = %q, want Japanese keyboard help", rendered)
	}
}

func TestTUIModelShowsActualBinaryName(t *testing.T) {
	original := os.Args[0]
	os.Args[0] = "/usr/local/bin/redxt-ops"
	t.Cleanup(func() { os.Args[0] = original })

	model := newTUIModel(NewHTTPClient("https://server.example.test", ""), nil, nil, nil, DefaultConfig().TUI)
	model.width, model.height = 100, 30
	if rendered := model.render(); !strings.Contains(rendered, "redxt-ops") || strings.Contains(rendered, "redxt-cli") {
		t.Fatalf("rendered TUI = %q, want actual invoked binary name", rendered)
	}
}

func TestTUIModelUsesCompactAndExpandedLayouts(t *testing.T) {
	model := newTUIModel(NewHTTPClient("https://server.example.test", ""), nil, nil, nil, DefaultConfig().TUI)
	model.width, model.height = 38, 9
	compact := model.render()
	if strings.Contains(compact, "Review service status") || strings.Contains(compact, "navigate") {
		t.Fatalf("compact layout includes expanded details: %q", compact)
	}
	model.width, model.height = 100, 30
	expanded := model.render()
	if !strings.Contains(expanded, "Review service status") || !strings.Contains(expanded, "up/down navigate |") {
		t.Fatalf("expanded layout omits details or keyboard help: %q", expanded)
	}
	if strings.ContainsAny(expanded, "↑↓·─…") {
		t.Fatalf("plain output contains Unicode decoration: %q", expanded)
	}
	model.useUnicode = true
	if unicodeView := model.render(); !strings.Contains(unicodeView, "navigate ·") || !strings.Contains(unicodeView, "─") {
		t.Fatalf("Unicode terminal output omits Unicode decorations: %q", unicodeView)
	}
}

func TestTUIHealthActionStartsAsyncProgress(t *testing.T) {
	model := newTUIModel(NewHTTPClient("https://server.example.test", ""), nil, nil, nil, DefaultConfig().TUI)
	updated, command := model.updateKey("1")
	model = updated.(tuiModel)
	if !model.loading || model.view != tuiViewHealth || command == nil {
		t.Fatalf("health action state = loading %t, view %d, command nil %t", model.loading, model.view, command == nil)
	}
}

func TestTUIMouseClickSelectsHealthAndViewEnablesMouseMode(t *testing.T) {
	model := newTUIModel(NewHTTPClient("https://server.example.test", ""), nil, nil, nil, DefaultConfig().TUI)
	model.useMouse = true
	if model.View().MouseMode != tea.MouseModeCellMotion {
		t.Fatal("enabled TUI mouse mode did not enable Bubble Tea cell motion")
	}
	updated, command := model.Update(tea.MouseClickMsg{X: 5, Y: 5, Button: tea.MouseLeft})
	result := updated.(tuiModel)
	if !result.loading || result.view != tuiViewHealth || command == nil {
		t.Fatalf("mouse health action state = loading %t, view %d, command nil %t", result.loading, result.view, command == nil)
	}
}
