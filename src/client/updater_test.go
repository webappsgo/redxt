package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/i18n"
)

func TestCLIVersionComparisonByChannel(t *testing.T) {
	tests := []struct {
		name      string
		current   string
		published string
		want      bool
		wantErr   bool
	}{
		{name: "stable newer", current: "1.9.9", published: "1.10.0", want: true},
		{name: "stable older", current: "2.0.0", published: "1.99.99", want: false},
		{name: "large stable component", current: "999999999999999999999.0.0", published: "1000000000000000000000.0.0", want: true},
		{name: "beta timestamp", current: "20261203090000-beta", published: "20261203100000-beta", want: true},
		{name: "devel changed id", current: "abcdef1", published: "1234567", want: true},
		{name: "devel same id", current: "abcdef1", published: "abcdef1", want: false},
		{name: "stable follows beta channel", current: "1.0.0", published: "20261203100000-beta", want: true},
		{name: "beta follows stable channel", current: "20261203100000-beta", published: "1.0.0", want: true},
		{name: "malformed devel", current: "release-candidate", published: "1234567", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := releaseIsNewer(test.current, test.published)
			if (err != nil) != test.wantErr {
				t.Fatalf("releaseIsNewer() error=%v, wantErr=%v", err, test.wantErr)
			}
			if err == nil && got != test.want {
				t.Fatalf("releaseIsNewer() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCLIMinimumVersionComparison(t *testing.T) {
	tests := []struct {
		current string
		minimum string
		want    bool
		wantErr bool
	}{
		{current: "1.2.9", minimum: "1.3.0", want: true},
		{current: "1.3.0", minimum: "1.3.0", want: false},
		{current: "20261203090000-beta", minimum: "20261203100000-beta", want: true},
		{current: "abcdef1", minimum: "1234567", want: true},
		{current: "devel", minimum: "1.0.0", want: true},
		{current: "1.0.0", minimum: "1.0", wantErr: true},
	}
	for _, test := range tests {
		got, err := versionBelowMinimum(test.current, test.minimum)
		if (err != nil) != test.wantErr {
			t.Errorf("versionBelowMinimum(%q, %q) error=%v, wantErr=%v", test.current, test.minimum, err, test.wantErr)
		}
		if err == nil && got != test.want {
			t.Errorf("versionBelowMinimum(%q, %q) = %v, want %v", test.current, test.minimum, got, test.want)
		}
	}
}

func TestCLIMinimumChannelMatchesPublishedChannel(t *testing.T) {
	tests := []struct {
		name    string
		minimum string
		version string
		wantErr bool
	}{
		{name: "matching beta", minimum: "20261203100000-beta", version: "20261203120000-beta"},
		{name: "minimum on wrong channel", minimum: "1.2.3", version: "20261203120000-beta", wantErr: true},
		{name: "empty release map", minimum: "1.2.3"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var releases map[string]cliRelease
			if test.version != "" {
				releases = map[string]cliRelease{"linux-amd64": {Version: test.version}}
			}
			err := validateCLIMinimumChannel(test.minimum, releases)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateCLIMinimumChannel() error=%v, wantErr=%v", err, test.wantErr)
			}
		})
	}
}

func TestCLIUpdateAutoConfigRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	cfg := DefaultConfig()
	if cfg.Update.Auto {
		t.Fatal("update.auto defaulted to true")
	}
	cfg.Update.Auto = true
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("save CLI config: %v", err)
	}
	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("load CLI config: %v", err)
	}
	if !loaded.Update.Auto {
		t.Fatal("update.auto did not persist")
	}
}

func TestCLIUpdateOutputUsesRequestedLanguage(t *testing.T) {
	oldVersion := Version
	Version = "1.0.0"
	t.Cleanup(func() { Version = oldVersion })
	platform := runtime.GOOS + "-" + runtime.GOARCH
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{"%s":{"version":"1.2.0","sha256":"%s"}},"cli_min_version":"1.0.0"}}`, platform, strings.Repeat("a", 64))
	}))
	defer server.Close()

	cfg := DefaultConfig()
	cfg.Lang = "es"
	options := &Options{Lang: "ja", Update: "check"}
	var stdout, stderr bytes.Buffer
	proceed, code := maybeUpdateCLI(NewHTTPClient(server.URL, ""), cfg, options, strings.NewReader(""), &stdout, &stderr, false)
	if proceed || code != 0 {
		t.Fatalf("check result proceed=%v code=%d stderr=%s", proceed, code, stderr.String())
	}
	want := i18n.TranslateFormat("ja", "update.cli.available", map[string]string{"version": "1.2.0", "current": "1.0.0"})
	if !strings.Contains(stdout.String(), want) {
		t.Fatalf("stdout = %q, want localized message %q", stdout.String(), want)
	}
}

func TestPromptForCLIUpdateLeavesFollowingInputAvailable(t *testing.T) {
	reader := strings.NewReader("yes\nhealth\n")
	if !promptForCLIUpdate(reader) {
		t.Fatal("promptForCLIUpdate rejected yes")
	}
	remaining, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read remaining input: %v", err)
	}
	if string(remaining) != "health\n" {
		t.Fatalf("remaining input = %q, want health command", remaining)
	}
}

func TestCLIAutoUpdateCheckUsesAutodiscover(t *testing.T) {
	oldVersion := Version
	Version = "1.2.0"
	t.Cleanup(func() { Version = oldVersion })
	platform := runtime.GOOS + "-" + runtime.GOARCH
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("request path = %q, want /api/autodiscover", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{"%s":{"version":"1.2.0","sha256":"%s"}},"cli_min_version":"1.2.0"}}`, platform, strings.Repeat("a", 64))
	}))
	defer server.Close()

	var stdout, stderr bytes.Buffer
	options := &Options{Update: "check"}
	proceed, code := maybeUpdateCLI(NewHTTPClient(server.URL, ""), DefaultConfig(), options, strings.NewReader(""), &stdout, &stderr, false)
	if proceed || code != 0 {
		t.Fatalf("check result proceed=%v code=%d stderr=%s", proceed, code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "CLI is up to date: 1.2.0") {
		t.Fatalf("check output = %q", stdout.String())
	}
}

func TestCLIMalformedMinimumStopsNormalRequests(t *testing.T) {
	oldVersion := Version
	Version = "1.0.0"
	t.Cleanup(func() { Version = oldVersion })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{},"cli_min_version":"1.0"}}`))
	}))
	defer server.Close()

	var stderr bytes.Buffer
	proceed, code := maybeUpdateCLI(NewHTTPClient(server.URL, ""), DefaultConfig(), &Options{}, strings.NewReader(""), io.Discard, &stderr, false)
	if proceed || code == 0 {
		t.Fatalf("malformed minimum allowed a request: proceed=%v code=%d", proceed, code)
	}
	if !strings.Contains(stderr.String(), i18n.Translate("en", "common.error")+": "+i18n.TranslateFormat("en", "update.cli.invalid_minimum", map[string]string{"error": ""})) {
		t.Fatalf("malformed minimum output = %q", stderr.String())
	}
}

func TestCLIRequiredMinimumWritesFailureToStderr(t *testing.T) {
	oldVersion := Version
	Version = "1.0.0"
	t.Cleanup(func() { Version = oldVersion })
	platform := runtime.GOOS + "-" + runtime.GOARCH
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"api":{"current_version":"v1"},"cli_versions":{"%s":{"version":"1.0.0","sha256":"%s"}},"cli_min_version":"1.1.0"}}`, platform, strings.Repeat("a", 64))
	}))
	defer server.Close()

	var stdout, stderr bytes.Buffer
	proceed, code := maybeUpdateCLI(NewHTTPClient(server.URL, ""), DefaultConfig(), &Options{}, strings.NewReader(""), &stdout, &stderr, false)
	if proceed || code != 1 {
		t.Fatalf("minimum-version result proceed=%v code=%d, want false and 1", proceed, code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	if !strings.HasPrefix(stderr.String(), "Error: CLI version 1.0.0 is below the required minimum 1.1.0") {
		t.Fatalf("stderr = %q, want a prefixed failure reason", stderr.String())
	}
}

func TestInstallCLIReleaseVerifiesBeforeReplacement(t *testing.T) {
	installed := []byte("old executable")
	updated := []byte("new executable")
	digest := sha256.Sum256(updated)
	expected := hex.EncodeToString(digest[:])
	platform := runtime.GOOS + "-" + runtime.GOARCH
	filename := fmt.Sprintf("redxt-cli-%s", platform)
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	var gotLanguage string
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/cli/binaries/"+filename {
			http.NotFound(w, r)
			return
		}
		attempts++
		gotLanguage = r.Header.Get("Accept-Language")
		if attempts == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write(updated)
	}))
	defer server.Close()

	currentPath := filepath.Join(t.TempDir(), filename)
	if err := os.WriteFile(currentPath, installed, 0o755); err != nil {
		t.Fatalf("write existing binary: %v", err)
	}
	client := NewHTTPClient(server.URL, "")
	client.Language = "ja"
	release := cliRelease{Version: "1.2.3", SHA256: expected}
	if err := installCLIRelease(client, "v1", platform, release, currentPath); err != nil {
		t.Fatalf("install verified release: %v", err)
	}
	if gotLanguage != "ja" {
		t.Fatalf("binary download Accept-Language = %q, want ja", gotLanguage)
	}
	if attempts != 2 {
		t.Fatalf("binary download attempts = %d, want 2 after one rate limit", attempts)
	}
	got, err := os.ReadFile(currentPath)
	if err != nil {
		t.Fatalf("read installed binary: %v", err)
	}
	if !bytes.Equal(got, updated) {
		t.Fatalf("installed bytes = %q, want %q", got, updated)
	}

	if err := os.WriteFile(currentPath, installed, 0o755); err != nil {
		t.Fatalf("restore existing binary: %v", err)
	}
	badRelease := cliRelease{Version: "1.2.4", SHA256: strings.Repeat("0", 64)}
	if err := installCLIRelease(client, "v1", platform, badRelease, currentPath); err == nil {
		t.Fatal("install with a checksum mismatch succeeded")
	}
	got, err = os.ReadFile(currentPath)
	if err != nil {
		t.Fatalf("read binary after rejected update: %v", err)
	}
	if !bytes.Equal(got, installed) {
		t.Fatalf("checksum failure changed installed bytes to %q", got)
	}
}
