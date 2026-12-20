package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/health"
)

func init() {
	agentPrivilegeLifecycleEnabled = false
}

func TestRunHelpUsesRequestedLanguageAndDocumentsCommands(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "ja", "--help"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(--help) = %d, want 0", code)
	}
	for _, want := range []string{"使用法:", "コマンド:", "register", "--server URL", "--token-file PATH", "シェル:"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("Run(--help) missing %q: %s", want, out.String())
		}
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

func TestAgentStartupErrorLocalizesDNSListenerDiagnostics(t *testing.T) {
	err := validateAgentDNSProtocolListener("[::1]", 0, "DoT")
	if err == nil {
		t.Fatal("validateAgentDNSProtocolListener() accepted an invalid port")
	}
	wrapped := fmt.Errorf("read agent DNS listener settings: %w", err)
	got := formatAgentStartupError("ja", "agent_status.startup_privilege_failed", wrapped)
	for _, want := range []string{"エージェントに必要な権限", "エージェントの DoT ポートは 1 から 65535"} {
		if !strings.Contains(got, want) {
			t.Errorf("formatAgentStartupError() = %q, want localized text %q", got, want)
		}
	}
	if strings.Contains(got, "agent DoT port") {
		t.Fatalf("formatAgentStartupError() retained hardcoded English diagnostic: %q", got)
	}
}

func TestRunInvalidFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--bogus"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 {
		t.Fatalf("Run(--bogus) = %d, want 2", code)
	}
}

func TestRunInvalidSubcommandUsesRequestedLanguage(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "ja", "bogus"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 || out.Len() != 0 {
		t.Fatalf("Run(bogus) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "エージェントコマンド") || !strings.Contains(errOut.String(), "使用法:") {
		t.Fatalf("Run(bogus) stderr = %q, want localized diagnostic and usage", errOut.String())
	}
}

func TestRunShellHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "ja", "--shell", "--help"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(--shell help) = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "bash") || !strings.Contains(out.String(), "使用法:") {
		t.Error("Run(--shell --help) missing localized shell help")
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
	if code != 2 {
		t.Fatalf("Run(--shell bogus) = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "Usage: ") || !strings.Contains(errOut.String(), "--shell (completions|init|help)") {
		t.Fatalf("Run(--shell bogus) stderr = %q, want usage hint", errOut.String())
	}
}

func TestRunShellCompletionsRejectPOSIXShells(t *testing.T) {
	for _, shell := range []string{"sh", "dash", "ksh"} {
		t.Run(shell, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Run([]string{"--shell", "completions", shell}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
			if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "Usage: ") || !strings.Contains(errOut.String(), "--shell completions") {
				t.Fatalf("Run(--shell completions %s) = %d, stdout %q, stderr %q", shell, code, out.String(), errOut.String())
			}
		})
	}
}

func TestRunShellUsageUsesRequestedLanguage(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "ja", "--shell", "completions", "dash"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 || out.Len() != 0 {
		t.Fatalf("Run(--shell completions dash) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "プログラム可能な補完に対応していません") || !strings.Contains(errOut.String(), "使用法:") {
		t.Fatalf("stderr = %q, want Japanese error and usage", errOut.String())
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
			if got := r.Header.Get("Accept-Language"); got != "ja" {
				t.Errorf("autodiscovery Accept-Language = %q, want ja", got)
			}
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"redxt"}}`))
			return
		}
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/agents/heartbeat") {
			t.Errorf("request = %s %s, want authenticated agent heartbeat", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer adm_agent-secret" {
			t.Errorf("Authorization = %q, want bearer credential", r.Header.Get("Authorization"))
		}
		if got := r.Header.Get("Accept-Language"); got != "ja" {
			t.Errorf("heartbeat Accept-Language = %q, want ja", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)

	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "ja", "--server", srv.URL, "--token-file", "-", "test"}, IO{
		In:  strings.NewReader("adm_agent-secret\n"),
		Out: &out,
		Err: &errOut,
	})
	if code != 0 {
		t.Fatalf("Run(test) = %d, want 0 (stderr: %s)", code, errOut.String())
	}
	for _, want := range []string{"接続を確認しています", "接続に成功しました: " + srv.URL, "認証は有効です", "エージェントは登録済みです"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("Run(test) output missing %q: %s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "adm_agent-secret") {
		t.Error("Run(test) output exposed the agent token")
	}
}

func TestRunNoArgsRequiresServer(t *testing.T) {
	version.Set("", "", "", "")
	t.Setenv("REDXT_AGENT_SERVER_PRIMARY", "")
	t.Setenv("REDXT_AGENT_TOKEN", "")
	t.Setenv("TOKEN", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)

	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "es"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 1 {
		t.Fatalf("Run(nil) = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "no hay un servidor configurado") {
		t.Errorf("Run(nil) error = %q, want localized missing server message", errOut.String())
	}
	if !strings.HasPrefix(errOut.String(), "Error: ") {
		t.Errorf("Run(nil) stderr = %q, want an Error: diagnostic", errOut.String())
	}
}

func TestRunLocalizesOrganizationAndDomainConfigurationErrors(t *testing.T) {
	tests := []struct {
		name   string
		token  string
		domain string
		port   string
		want   string
	}{
		{name: "organization token requires org", token: "org_agent-token", want: "un agente de organización necesita --org"},
		{name: "invalid domain candidate", token: "adm_agent-token", domain: "example.test", port: "invalid", want: "candidato de servidor DOMAIN/PORT no válido"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			version.Set("", "", "", "")
			t.Setenv("CONFIG_DIR", t.TempDir())
			t.Setenv("TOKEN", test.token)
			t.Setenv("REDXT_AGENT_TOKEN", "")
			t.Setenv("REDXT_AGENT_SERVER_PRIMARY", "")
			t.Setenv("DOMAIN", test.domain)
			t.Setenv("PORT", test.port)
			var out, errOut bytes.Buffer
			code := Run([]string{"--lang", "es"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
			if code != 2 {
				t.Fatalf("Run() = %d, want 2 (stderr: %s)", code, errOut.String())
			}
			if !strings.Contains(errOut.String(), test.want) {
				t.Fatalf("Run() stderr %q does not contain localized text %q", errOut.String(), test.want)
			}
		})
	}
}

func TestRunLocalizesConfigLoadAndColorErrors(t *testing.T) {
	t.Run("config load", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(dir+"/agent.yml", []byte("server:\n  timeout: [\n"), 0o600); err != nil {
			t.Fatalf("write invalid config: %v", err)
		}
		t.Setenv("CONFIG_DIR", dir)
		var out, errOut bytes.Buffer
		if code := Run([]string{"--lang", "es"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut}); code != 1 {
			t.Fatalf("Run() = %d, want 1 (stderr: %s)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "no se pudo cargar la configuración del agente") {
			t.Fatalf("config error is not localized: %q", errOut.String())
		}
	})
	t.Run("invalid color", func(t *testing.T) {
		t.Setenv("CONFIG_DIR", t.TempDir())
		var out, errOut bytes.Buffer
		if code := Run([]string{"--lang", "es", "--color", "invalid"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut}); code != 2 {
			t.Fatalf("Run() = %d, want 2 (stderr: %s)", code, errOut.String())
		}
		if !strings.Contains(errOut.String(), "opción --color no válida") {
			t.Fatalf("color error is not localized: %q", errOut.String())
		}
	})
}

func TestRunServiceUnknownActionUsesRequestedLanguage(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "es", "--service", "bogus"}, IO{Out: &out, Err: &errOut})
	if code != 2 || out.Len() != 0 {
		t.Fatalf("Run(--service bogus) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "acción de servicio desconocida: bogus") {
		t.Fatalf("service error is not localized: %q", errOut.String())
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
