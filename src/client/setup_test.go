package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/i18n"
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
	result, err := inlineSetupWizard(strings.NewReader(server.URL+"\n\n\n"), &out, &strings.Builder{}, path, path, false, DefaultConfig(), "en")
	if err != nil {
		t.Fatalf("inlineSetupWizard() error = %v", err)
	}
	if result.server != server.URL || result.token != "" {
		t.Fatalf("setup result = %#v", result)
	}
	if !strings.Contains(out.String(), i18n.TranslateFormat("en", "client_setup.connected", map[string]string{"name": "redxt", "version": "1.2.3"})) {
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
	result, err := inlineSetupWizard(strings.NewReader(server.URL+"\nuser-token\ny\n"), &out, &strings.Builder{}, filepath.Join(dir, "cli.yml"), filepath.Join(dir, "cli.yml"), false, DefaultConfig(), "en")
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

func TestInlineSetupWizardUsesSelectedLanguage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"api":{"current_version":"v1"},"name":"redxt","version":"1.2.3"}}`)
	}))
	defer server.Close()
	var out strings.Builder
	dir := t.TempDir()
	_, err := inlineSetupWizard(strings.NewReader(server.URL+"\n\n\n"), &out, &strings.Builder{}, filepath.Join(dir, "cli.yml"), filepath.Join(dir, "cli.yml"), false, DefaultConfig(), "es")
	if err != nil {
		t.Fatalf("inlineSetupWizard() error = %v", err)
	}
	for _, key := range []string{"intro", "server_url_prompt", "api_token_prompt", "save_config_prompt"} {
		if message := i18n.Translate("es", "client_setup."+key); !strings.Contains(out.String(), message) {
			t.Errorf("Spanish setup output is missing %q: %q", message, out.String())
		}
	}
	connected := i18n.TranslateFormat("es", "client_setup.connected", map[string]string{"name": "redxt", "version": "1.2.3"})
	if !strings.Contains(out.String(), connected) {
		t.Errorf("Spanish setup output is missing %q: %q", connected, out.String())
	}
	if !isSetupAffirmative("sí", "es") || !isSetupAffirmative("ja", "de") || !isSetupAffirmative("はい", "ja") || isSetupAffirmative("nein", "de") {
		t.Fatal("localized setup confirmation parsing is incorrect")
	}
}
