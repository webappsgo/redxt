package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
	if !strings.Contains(out.String(), "Server: https://server.example.test") {
		t.Error("RunTUI() did not print the shared CLI startup banner")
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
	if !strings.Contains(errOut.String(), "unknown choice") {
		t.Error("RunTUI() should report unknown choices")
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
	if !strings.Contains(out.String(), "Status:   ") || !strings.Contains(out.String(), "healthy") {
		t.Fatalf("TUI health choice did not render server status: %q", out.String())
	}
}
