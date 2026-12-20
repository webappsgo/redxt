package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func TestRunHelpUsesExplicitLanguageWithoutLoadingConfig(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--config", "/path/that/does/not/exist", "--lang", "ja", "--help"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(--help) = %d, stderr = %q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "使用法:") || !strings.Contains(out.String(), "サーバー URL") {
		t.Fatalf("help = %q, want Japanese help", out.String())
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

func TestRunInvalidColorUsesLocalizedUsage(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "ja", "--color", "invalid", "health"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 || out.Len() != 0 {
		t.Fatalf("Run(--color invalid) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "エラー:") || !strings.Contains(errOut.String(), "使用法:") || strings.Contains(errOut.String(), "invalid --color") {
		t.Fatalf("stderr = %q, want Japanese error and usage hint", errOut.String())
	}
}

func TestRunInvalidDomainPortUsesRequestedLanguage(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	t.Setenv("DOMAIN", "redxt.example")
	t.Setenv("PORT", "invalid")
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "es", "health"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 || out.Len() != 0 {
		t.Fatalf("Run(health) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "Candidato de servidor DOMAIN/PORT no válido") || strings.Contains(errOut.String(), "invalid DOMAIN/PORT server candidate") {
		t.Fatalf("stderr = %q, want localized DOMAIN/PORT error", errOut.String())
	}
}

func TestRunConfigLoadErrorUsesRequestedLanguage(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.WriteFile(filepath.Join(configDir, "cli.yml"), []byte("server: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "es", "health"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "No se pudo cargar la configuración del cliente") {
		t.Fatalf("Run(health) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

func TestRunTokenFileErrorUsesRequestedLanguage(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	var out, errOut bytes.Buffer
	missingToken := filepath.Join(t.TempDir(), "missing-token")
	code := Run([]string{"--lang", "es", "--token-file", missingToken, "health"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "No se pudo leer el archivo del token") {
		t.Fatalf("Run(health) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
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

func TestRunShellHelpUsesExplicitLanguage(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--shell", "help", "--lang=ja"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(--shell help) = %d, stderr = %q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "使用法:") || !strings.Contains(out.String(), "シェル連携") {
		t.Fatalf("shell help = %q, want Japanese help", out.String())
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
	if !strings.Contains(out.String(), "--key-secret-file") {
		t.Error("Run(--shell completions bash) omitted the DNS TSIG credential file flag")
	}
	if !strings.Contains(out.String(), "--sig0-private-key-file") || !strings.Contains(out.String(), "--sig0-public-key-file") {
		t.Error("Run(--shell completions bash) omitted the DNS SIG(0) key file flags")
	}
}

func TestRunDNSUpdateHelpDoesNotRequireWebConfiguration(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"dns", "update", "--help"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 || !strings.Contains(out.String(), "RFC 2136") || !strings.Contains(out.String(), "SIG(0)") || errOut.Len() != 0 {
		t.Fatalf("Run(dns update --help) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
}

func TestRunDNSUpdateUsageErrorsIncludeHint(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "unknown child", args: []string{"dns", "query"}},
		{name: "missing required options", args: []string{"dns", "update"}},
		{name: "invalid timeout", args: []string{"dns", "update", "--timeout", "0s"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Run(test.args, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
			if code != 2 || out.Len() != 0 {
				t.Fatalf("Run(%v) = %d, stdout %q, stderr %q", test.args, code, out.String(), errOut.String())
			}
			if !strings.Contains(errOut.String(), "dns update [flags] [script]") {
				t.Fatalf("Run(%v) stderr = %q, want DNS UPDATE usage hint", test.args, errOut.String())
			}
		})
	}
}

func TestRunDNSUpdateUsageUsesRequestedLanguage(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "es", "dns", "query"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 || out.Len() != 0 {
		t.Fatalf("Run(dns query) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "Se esperaba el comando dns update.") || !strings.Contains(errOut.String(), "Uso:") {
		t.Fatalf("Run(dns query) stderr = %q, want Spanish error and usage", errOut.String())
	}
}

func TestRunDNSUpdateValidationUsesRequestedLanguage(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "ja", "dns", "update"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 || out.Len() != 0 {
		t.Fatalf("Run(dns update) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "エラー:") || !strings.Contains(errOut.String(), "TSIG では --key-name と --key-secret-file") || !strings.Contains(errOut.String(), "使用法:") || strings.Contains(errOut.String(), "are required") {
		t.Fatalf("stderr = %q, want Japanese validation error and usage hint", errOut.String())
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
	code := Run([]string{"--lang", "es", "--shell", "completions", "sh"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 || out.Len() != 0 {
		t.Fatalf("Run(--shell completions sh) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "no admite autocompletado programable") || !strings.Contains(errOut.String(), "Uso:") {
		t.Fatalf("stderr = %q, want Spanish error and usage", errOut.String())
	}
}

func TestRunUnknownCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)

	var out, errOut bytes.Buffer
	code := Run([]string{"--server", "http://127.0.0.1:0", "bogus"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 {
		t.Fatalf("Run(bogus) = %d, want 2", code)
	}
	if !strings.Contains(strings.ToLower(errOut.String()), "unknown command") {
		t.Error("Run(bogus) should report the unknown command")
	}
	if !strings.HasPrefix(errOut.String(), "Error: ") {
		t.Errorf("Run(bogus) stderr = %q, want an Error: diagnostic", errOut.String())
	}
	if !strings.Contains(errOut.String(), "Usage: ") || !strings.Contains(errOut.String(), "[health|dns update]") {
		t.Errorf("Run(bogus) stderr = %q, want usage hint", errOut.String())
	}
}

func TestRunUnknownCommandUsesRequestedLanguage(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run([]string{"--lang", "es", "bogus"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 2 || out.Len() != 0 {
		t.Fatalf("Run(bogus) = %d, stdout %q, stderr %q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "Comando desconocido") || !strings.Contains(errOut.String(), "Uso:") {
		t.Fatalf("Run(bogus) stderr = %q, want Spanish error and usage hint", errOut.String())
	}
}

func TestRunHealthCommand(t *testing.T) {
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
	code := Run([]string{"--server", srv.URL, "health"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(health) = %d, want 0 (stderr: %s)", code, errOut.String())
	}
}

func TestRunNoArgsUsesPlainHelpForDumbTerminal(t *testing.T) {
	version.Set("", "", "", "")
	t.Setenv("REDXT_SERVER_PRIMARY", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)
	t.Setenv("TERM", "dumb")

	var out, errOut bytes.Buffer
	code := Run(nil, IO{In: strings.NewReader("quit\n"), Out: &out, Err: &errOut})
	if code != 0 {
		t.Fatalf("Run(nil) = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "Usage:") {
		t.Error("Run(nil) did not show plain CLI help")
	}
	if strings.Contains(out.String(), "redxt-cli - interactive mode") || strings.Contains(out.String(), "\n> ") {
		t.Error("Run(nil) launched the TUI in TERM=dumb mode")
	}
}

func TestRunTokenFileMissing(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_DIR", dir)

	var out, errOut bytes.Buffer
	code := Run([]string{"--token-file", dir + "/missing"}, IO{In: strings.NewReader(""), Out: &out, Err: &errOut})
	if code != 1 {
		t.Fatalf("Run(--token-file missing) = %d, want 1", code)
	}
}
