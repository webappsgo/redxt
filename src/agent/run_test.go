package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/health"
)

func TestRunHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--help"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(--help) = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "--server") {
		t.Error("Run(--help) did not print help text")
	}
}

func TestRunVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--version"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(--version) = %d, want 0", code)
	}
	if out.Len() == 0 {
		t.Error("Run(--version) produced no output")
	}
}

func TestRunInvalidFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--bogus"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 {
		t.Fatalf("Run(--bogus) = %d, want 2", code)
	}
}

func TestRunShellHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--shell", "help"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(--shell help) = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "bash") {
		t.Error("Run(--shell help) missing shell list")
	}
}

func TestRunShellCompletions(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--shell", "completions", "bash"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(--shell completions bash) = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	if out.Len() == 0 {
		t.Error("Run(--shell completions bash) produced no output")
	}
}

func TestRunShellUnknownSubcommand(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--shell", "bogus"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 1 {
		t.Fatalf("Run(--shell bogus) = %d, want 1", code)
	}
}

func TestRunStatusFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"redxt"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(health.Response{Status: health.StatusHealthy})
	}))
	defer srv.Close()

	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)

	var out, errOut bytes.Buffer
	code := Run([]string{"--server", srv.URL, "--status"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(--status) = %d, want 0 (stderr: %s)", code, errOut.String())
	}
}

func TestRunStatusSubcommand(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/autodiscover" {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"redxt"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(health.Response{Status: health.StatusHealthy})
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)

	var out, errOut bytes.Buffer
	code := Run([]string{"--server", srv.URL, "status"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(status) = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Status:") {
		t.Errorf("Run(status) output missing health status: %q", out.String())
	}
}

func TestRunTestSubcommandVerifiesRegisteredAgent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			if r.Header.Get("Authorization") != "" {
				t.Errorf("autodiscovery received Authorization = %q", r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"redxt"}}`))
			return
		}
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/agents/heartbeat") {
			t.Errorf("request = %s %s, want authenticated agent heartbeat", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer agent-secret" {
			t.Errorf("Authorization = %q, want bearer credential", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)

	var out, errOut bytes.Buffer
	code := Run([]string{"--server", srv.URL, "--token-file", "-", "test"}, IO{
		In:  strings.NewReader("agent-secret\n"),
		Out: &out,
		Err: &errOut,
	})
	if code != 0 {
		t.Fatalf("Run(test) = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	for _, want := range []string{"Testing connection to " + srv.URL, "Connection successful", "Authentication valid", "Agent registered"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("Run(test) output missing %q: %s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "agent-secret") {
		t.Error("Run(test) output exposed the agent token")
	}
}

func TestRunNoArgsRequiresServer(t *testing.T) {
	version.Set("", "", "", "")
	t.Setenv("REDXT_AGENT_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)

	var out, errOut bytes.Buffer
	code := Run(nil, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 1 {
		t.Fatalf("Run(nil) = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "no server configured") {
		t.Errorf("Run(nil) error = %q, want missing server message", errOut.String())
	}
}

func TestRunUnknownSubcommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)
	var out, errOut bytes.Buffer
	if code := Run([]string{"unknown"}, IO{Out: &out, Err: &errOut}); code != 2 {
		t.Fatalf("Run(unknown) = %d, want 2", code)
	}
}

func TestRunTokenFileMissing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)

	tokenFilePath := dir + "/agent.yml"
	if err := os.WriteFile(tokenFilePath, []byte("auth:\n  token_file: "+dir+"/missing\n"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	var out, errOut bytes.Buffer
	code := Run(nil, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 1 {
		t.Fatalf("Run() = %d, want 1 (stderr: %s)", code, errOut.String())
	}
}
