package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInlineSetupWizardChecksAndSavesServer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"api":{"current_version":"v1"},"name":"redxt","version":"1.2.3"}}`)
	}))
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "cli.yml")
	var out strings.Builder
	result, err := inlineSetupWizard(strings.NewReader(server.URL+"\n\n\n"), &out, &strings.Builder{}, path, path, false, DefaultConfig())
	if err != nil {
		t.Fatalf("inlineSetupWizard() error = %v", err)
	}
	if result.server != server.URL || result.token != "" {
		t.Fatalf("setup result = %#v", result)
	}
	if !strings.Contains(out.String(), "Connected to redxt 1.2.3") {
		t.Fatalf("setup output = %q", out.String())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "primary: "+server.URL) {
		t.Fatalf("saved config = %q", data)
	}
}

func TestInlineSetupWizardChecksSuppliedToken(t *testing.T) {
	var authSeen bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = fmt.Fprint(w, `{"ok":true,"data":{"api":{"current_version":"v1"},"name":"redxt","version":"1.2.3"}}`)
			return
		}
		if r.URL.Path == "/api/v1/server/auth/check" {
			authSeen = r.Header.Get("Authorization") == "Bearer user-token"
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"ok":true,"data":{"kind":"user"}}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	dir := t.TempDir()
	var out strings.Builder
	result, err := inlineSetupWizard(strings.NewReader(server.URL+"\nuser-token\ny\n"), &out, &strings.Builder{}, filepath.Join(dir, "cli.yml"), filepath.Join(dir, "cli.yml"), false, DefaultConfig())
	if err != nil {
		t.Fatalf("inlineSetupWizard() error = %v", err)
	}
	if !authSeen || result.token != "user-token" {
		t.Fatalf("token check = %v, result = %#v", authSeen, result)
	}
	if strings.Contains(out.String(), "user-token") {
		t.Fatalf("wizard output exposed the token: %q", out.String())
	}
}
