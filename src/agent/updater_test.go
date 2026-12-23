package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/i18n"

	"github.com/webappsgo/redxt/src/common/version"
)

func TestDownloadAgentBinaryRetriesRateLimitAndReplacesPartialData(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if r.Header.Get("Authorization") != "Bearer update-token" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if attempts == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("complete-binary"))
	}))
	defer server.Close()

	destination := filepath.Join(t.TempDir(), "agent.bin")
	client := NewHTTPClient(server.URL, "update-token")
	if err := downloadAgentBinary(context.Background(), client, "v1", "redxt-agent-linux-amd64", destination); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || string(data) != "complete-binary" {
		t.Fatalf("attempts = %d, downloaded bytes = %q", attempts, data)
	}
}

func TestAgentVersionNewer(t *testing.T) {
	tests := []struct {
		current, published string
		want               bool
	}{
		{"1.2.3", "1.2.4", true},
		{"1.10.0", "1.9.9", false},
		{"20260101000000-beta", "20260102000000-beta", true},
		{"devel", "devel", false},
		{"1.2.3", "20260101000000-beta", true},
	}
	for _, test := range tests {
		got, err := agentVersionNewer(test.current, test.published)
		if err != nil {
			t.Fatalf("agentVersionNewer(%q, %q): %v", test.current, test.published, err)
		}
		if got != test.want {
			t.Errorf("agentVersionNewer(%q, %q) = %t, want %t", test.current, test.published, got, test.want)
		}
	}
}

func TestCompletePendingAgentUpdateAfterRestart(t *testing.T) {
	version.Set("2.0.0", "abc1234", "0", "redxt.us")
	dataDir := t.TempDir()
	if err := writePendingAgentUpdate(dataDir, "1.9.0", "2.0.0"); err != nil {
		t.Fatalf("write pending update: %v", err)
	}
	var output bytes.Buffer
	completePendingAgentUpdate(dataDir, &output)
	if !strings.Contains(output.String(), "agent.update_completed") || !strings.Contains(output.String(), `current_version="1.9.0"`) || !strings.Contains(output.String(), `version="2.0.0"`) {
		t.Fatalf("completion event = %q", output.String())
	}
	if _, err := os.Stat(pendingAgentUpdatePath(dataDir)); !os.IsNotExist(err) {
		t.Fatalf("pending marker still exists, stat error = %v", err)
	}
}

func TestAgentVersionBelowMinimum(t *testing.T) {
	for _, test := range []struct {
		current, minimum string
		want             bool
	}{
		{"1.2.3", "1.2.4", true},
		{"1.2.4", "1.2.4", false},
		{"20260101000000-beta", "20260102000000-beta", true},
		{"devel", "1.0.0", true},
	} {
		got, err := agentVersionBelowMinimum(test.current, test.minimum)
		if err != nil {
			t.Fatalf("agentVersionBelowMinimum(%q, %q): %v", test.current, test.minimum, err)
		}
		if got != test.want {
			t.Errorf("agentVersionBelowMinimum(%q, %q) = %t, want %t", test.current, test.minimum, got, test.want)
		}
	}
}

func TestMaybeUpdateAgentCheckUsesAuthenticatedAutodiscovery(t *testing.T) {
	var authenticated bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("request path = %s", r.URL.Path)
		}
		authenticated = r.Header.Get("Authorization") == "Bearer agent-test-token"
		versionMap := map[string]agentRelease{}
		if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
			versionMap["linux-amd64"] = agentRelease{Version: version.Version(), SHA256: strings.Repeat("0", 64)}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": map[string]any{"api": map[string]string{"current_version": "v1"}, "agent_versions": versionMap, "agent_min_version": ""}})
	}))
	defer srv.Close()
	client := NewHTTPClient(srv.URL, "agent-test-token")
	var out, errOut bytes.Buffer
	if code := maybeUpdateAgent(client, "check", &out, &errOut); code != 0 {
		t.Fatalf("check code = %d, stderr = %s", code, errOut.String())
	}
	if !authenticated {
		t.Fatal("autodiscovery request omitted agent bearer token")
	}
	if !strings.Contains(out.String(), "Agent is up to date") {
		t.Fatalf("check output = %q", out.String())
	}
}

func TestMaybeUpdateAgentOutputUsesConfiguredLanguage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"data": map[string]any{
				"api":            map[string]string{"current_version": "v1"},
				"agent_versions": map[string]agentRelease{},
			},
		})
	}))
	defer server.Close()

	client := NewHTTPClient(server.URL, "agent-test-token")
	client.Language = "ja"
	var out, errOut bytes.Buffer
	if code := maybeUpdateAgent(client, "check", &out, &errOut); code != 1 {
		t.Fatalf("check code = %d, want 1", code)
	}
	want := i18n.TranslateFormat("ja", "update.agent.no_release", map[string]string{"platform": runtime.GOOS + "-" + runtime.GOARCH, "current": version.Version()})
	if !strings.Contains(errOut.String(), want) {
		t.Fatalf("stderr = %q, want localized message %q", errOut.String(), want)
	}
	if !strings.HasPrefix(errOut.String(), i18n.Translate("ja", "common.error")+": ") {
		t.Fatalf("stderr = %q, want localized error prefix", errOut.String())
	}
}

func TestMaybeUpdateAgentRequiresToken(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := maybeUpdateAgent(NewHTTPClient("https://example.com", ""), "check", &out, &errOut); code != 1 {
		t.Fatalf("check code = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "require an agent token") {
		t.Fatalf("stderr = %q", errOut.String())
	}
	if !strings.HasPrefix(errOut.String(), "Error: ") {
		t.Fatalf("stderr = %q, want an Error: diagnostic", errOut.String())
	}
}

func TestMaybeUpdateAgentMissingReleaseIsAnErrorOnStderr(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"data": map[string]any{
				"api":            map[string]string{"current_version": "v1"},
				"agent_versions": map[string]agentRelease{},
			},
		})
	}))
	defer server.Close()

	var out, errOut bytes.Buffer
	if code := maybeUpdateAgent(NewHTTPClient(server.URL, "agent-test-token"), "check", &out, &errOut); code != 1 {
		t.Fatalf("check code = %d, want 1 (stderr %q)", code, errOut.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want empty on failure", out.String())
	}
	message := i18n.TranslateFormat("en", "update.agent.no_release", map[string]string{"platform": runtime.GOOS + "-" + runtime.GOARCH, "current": version.Version()})
	if !strings.Contains(errOut.String(), i18n.Translate("en", "common.error")+": "+message) {
		t.Fatalf("stderr = %q, want a prefixed missing-release error", errOut.String())
	}
}

func TestMaybeUpdateAgentRequiredMinimumWritesFailureToStderr(t *testing.T) {
	current := version.Version()
	version.Set("1.0.0", "", "", "")
	t.Cleanup(func() { version.Set(current, "", "", "") })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"data": map[string]any{
				"api":               map[string]string{"current_version": "v1"},
				"agent_versions":    map[string]agentRelease{},
				"agent_min_version": "1.1.0",
			},
		})
	}))
	defer server.Close()

	var stdout, stderr bytes.Buffer
	if code := maybeUpdateAgent(NewHTTPClient(server.URL, "agent-test-token"), "yes", &stdout, &stderr); code != 1 {
		t.Fatalf("update code = %d, want 1 (stderr %q)", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", stdout.String())
	}
	message := i18n.TranslateFormat("en", "update.agent.below_minimum", map[string]string{"current": "1.0.0", "minimum": "1.1.0"})
	if !strings.Contains(stderr.String(), i18n.Translate("en", "common.error")+": "+message) {
		t.Fatalf("stderr = %q, want a prefixed minimum-version failure", stderr.String())
	}
}
