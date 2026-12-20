package server

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestAgentInstallerHandlerServesPrivateBootstrapScript(t *testing.T) {
	response := httptest.NewRecorder()
	NewAgentInstallerHandler().ServeHTTP(response, httptest.NewRequest("GET", "/install-agent", nil))
	if got := response.Header().Get("Content-Type"); got != "text/x-shellscript; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	for _, want := range []string{
		"${REDXT_AGENT_TOKEN:-}", "header = \"Authorization: Bearer $agent_token\"",
		"--server \"$server_url\" register", "--service --install",
		"install_dir=/usr/local/bin", "install_path=$install_dir/redxt-agent",
	} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("installer script is missing %q", want)
		}
	}
	if strings.Contains(response.Body.String(), "--token ") {
		t.Fatal("installer script passes the agent token in an argument")
	}
}

func TestRouterServesAgentInstaller(t *testing.T) {
	response := httptest.NewRecorder()
	NewRouter(testOptions(t)).ServeHTTP(response, httptest.NewRequest("GET", "/install-agent", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /install-agent status = %d", response.Code)
	}
	if got := response.Header().Get("Content-Type"); got != "text/x-shellscript; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	if !strings.Contains(response.Body.String(), "redxt-agent") {
		t.Fatal("GET /install-agent did not return the agent bootstrap")
	}
}

func TestAgentInstallerScriptParsesAsPOSIXShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell is not available on Windows")
	}
	response := httptest.NewRecorder()
	NewAgentInstallerHandler().ServeHTTP(response, httptest.NewRequest("GET", "/install-agent", nil))
	command := exec.Command("sh", "-n")
	command.Stdin = strings.NewReader(response.Body.String())
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("sh -n installer: %v: %s", err, output)
	}
}

func TestAgentInstallerDoesNotEchoUnexpectedArguments(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell is not available on Windows")
	}
	response := httptest.NewRecorder()
	NewAgentInstallerHandler().ServeHTTP(response, httptest.NewRequest("GET", "/install-agent", nil))
	command := exec.Command("sh", "-s", "--", "test-credential-marker")
	command.Stdin = strings.NewReader(response.Body.String())
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatal("installer accepted an unexpected argument")
	}
	if strings.Contains(string(output), "test-credential-marker") {
		t.Fatal("installer echoed an unexpected argument")
	}
}
