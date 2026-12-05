package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSaveServerIfUnsetOnlyReplacesEmptyOrInvalidPrimary(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"redxt"}}`)
	}))
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "cli.yml")
	if err := saveServerIfUnset(path, server.URL); err != nil {
		t.Fatalf("save empty primary: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.URL != server.URL {
		t.Fatalf("saved primary = %q, want %q", cfg.Server.URL, server.URL)
	}
	if err := os.WriteFile(path, []byte("server:\n  primary: "+server.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveServerIfUnset(path, "https://other.example.test"); err != nil {
		t.Fatalf("preserve valid primary: %v", err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.URL != server.URL {
		t.Fatalf("valid primary overwritten: %q", cfg.Server.URL)
	}
	if err := os.WriteFile(path, []byte("server:\n  primary: https://invalid.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveServerIfUnset(path, server.URL); err != nil {
		t.Fatalf("replace invalid primary: %v", err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.URL != server.URL {
		t.Fatalf("invalid primary not replaced: %q", cfg.Server.URL)
	}
}
