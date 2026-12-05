package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/version"
)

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

func TestMaybeUpdateAgentRequiresToken(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := maybeUpdateAgent(NewHTTPClient("https://example.com", ""), "check", &out, &errOut); code != 1 {
		t.Fatalf("check code = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "require an agent token") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}
