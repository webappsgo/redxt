package startup

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/cli"
	"github.com/webappsgo/redxt/src/common/i18n"
	"github.com/webappsgo/redxt/src/common/version"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/pidfile"
	"github.com/webappsgo/redxt/src/security"
)

// testArgs points every directory flag at a fresh temporary tree so a
// test never touches the real system locations.
func testArgs(t *testing.T, extra ...string) []string {
	t.Helper()
	previousLifecycle := startupPrivilegeLifecycleEnabled
	startupPrivilegeLifecycleEnabled = false
	t.Cleanup(func() { startupPrivilegeLifecycleEnabled = previousLifecycle })
	t.Setenv("DNS_PORT", "")
	t.Setenv("PORT", "")
	t.Setenv("LISTEN", "")
	t.Setenv("DOT_PORT", "")
	t.Setenv("DOQ_PORT", "")

	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	port := dnsPortForTest(t)
	httpPort := httpPortForTest(t)
	config := "dns:\n  address: 127.0.0.1\n  port: " + strconv.Itoa(port) + "\nserver:\n  listen: 127.0.0.1\n  port: " + strconv.Itoa(httpPort) + "\n  security:\n    blocklists:\n      enabled: false\n"
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--config", configDir,
		"--data", filepath.Join(root, "data"),
		"--cache", filepath.Join(root, "cache"),
		"--log", filepath.Join(root, "log"),
		"--backup", filepath.Join(root, "backup"),
		"--pid", filepath.Join(root, "run", "redxt.pid"),
		"--color", "no",
	}
	return append(args, extra...)
}

func httpPortForTest(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

func dnsPortForTest(t *testing.T) int {
	t.Helper()
	for range 10 {
		packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := packetConn.LocalAddr().(*net.UDPAddr).Port
		tcpListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			_ = tcpListener.Close()
			_ = packetConn.Close()
			return port
		}
		_ = packetConn.Close()
	}
	t.Fatal("could not reserve a local port for the DNS listener")
	return 0
}

// startForTest runs steps 6 through 15 and registers the teardown.
func startForTest(t *testing.T, args []string) (*Server, *strings.Builder) {
	t.Helper()

	opts, err := cli.Parse("redxt", args, io.Discard)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}

	out := &strings.Builder{}
	server, err := Start(context.Background(), opts, IO{Out: out, Err: io.Discard})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() {
		if server.Log != nil {
			_ = server.Shutdown()
		}
	})
	return server, out
}

func TestStartWithUnreadableSecretsFailsClosed(t *testing.T) {
	args := testArgs(t)
	secretsPath := filepath.Join(args[1], "secrets.yml")
	malformed := "server: [unterminated\n"
	if err := os.WriteFile(secretsPath, []byte(malformed), 0o600); err != nil {
		t.Fatalf("write malformed secrets file: %v", err)
	}
	server, _ := startForTest(t, args)
	if !server.Config.SecretsUnavailable() {
		t.Fatal("server did not retain the unreadable secrets state")
	}
	if server.Config.Server.Token != "" || server.Config.Server.Security.EncryptionKey != "" {
		t.Fatal("startup generated credentials while secrets.yml was unreadable")
	}
	if server.Config.Server.Metrics.Auth.Tokens.Prometheus != "" || server.Config.Server.Metrics.Auth.Tokens.Grafana != "" || server.Config.Server.Metrics.Auth.Tokens.Loki != "" {
		t.Fatal("startup generated metrics credentials while secrets.yml was unreadable")
	}
	if server.firstRunOperatorToken != "" {
		t.Fatal("startup queued an operator token disclosure without a writable secrets file")
	}
	if server.ServerDB == nil || server.UsersDB == nil || server.HTTP == nil {
		t.Fatal("server did not start its database and HTTP services")
	}
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read malformed secrets file: %v", err)
	}
	if string(data) != malformed {
		t.Fatalf("malformed secrets file changed: %q", data)
	}
	logData, err := os.ReadFile(filepath.Join(server.Paths.Logs, "server.log"))
	if err != nil {
		t.Fatalf("read server.log: %v", err)
	}
	expectedLog := "Secrets file " + secretsPath + " line " + strconv.Itoa(server.Config.SecretsErrorLine()) + " is unreadable"
	if server.Config.SecretsErrorLine() == 0 || !strings.Contains(string(logData), expectedLog) {
		t.Fatalf("server.log does not identify the unreadable secrets file and line: %s", logData)
	}
	found := false
	for _, check := range health.RegisteredChecks() {
		if check.Key == healthSecretsUnreadable && check.Value == health.CheckDegraded {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("health did not report secrets_unreadable as degraded")
	}
	if got := server.healthProbe(context.Background()).State.DegradedReasons; !slices.Contains(got, healthSecretsUnreadable) {
		t.Fatalf("health degraded reasons = %v, want %q", got, healthSecretsUnreadable)
	}
}

func TestStartWithInvalidOperatorTokenRemainsAvailableAndDegraded(t *testing.T) {
	args := testArgs(t)
	secretsPath := filepath.Join(args[1], "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  operator_token: invalid-token\n"), 0o600); err != nil {
		t.Fatalf("write secrets.yml: %v", err)
	}
	server, _ := startForTest(t, args)
	if server.Config.Server.Token != "invalid-token" {
		t.Fatalf("server.operator_token = %q, want invalid value preserved", server.Config.Server.Token)
	}
	if server.firstRunOperatorToken != "" {
		t.Fatal("invalid operator token was queued for first-run disclosure")
	}
	found := false
	for _, check := range health.RegisteredChecks() {
		if check.Key == healthServerTokenInvalid && check.Value == health.CheckDegraded {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("health did not report server_token_invalid as degraded")
	}
	if got := server.healthProbe(context.Background()).State.DegradedReasons; !slices.Contains(got, healthServerTokenInvalid) {
		t.Fatalf("health degraded reasons = %v, want %q", got, healthServerTokenInvalid)
	}
}

// TestStartCreatesTheWholeTree covers startup steps 7 through 15: every
// directory, the configuration, the log files, and both databases must
// exist once Start returns.
func TestStartCreatesTheWholeTree(t *testing.T) {
	server, out := startForTest(t, testArgs(t))

	for name, dir := range map[string]string{
		"config":   server.Paths.Config,
		"data":     server.Paths.Data,
		"cache":    server.Paths.Cache,
		"logs":     server.Paths.Logs,
		"backup":   server.Paths.Backup,
		"database": server.Paths.DB,
		"ssl":      server.Paths.SSL,
		"security": server.Paths.Security,
	} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("%s directory missing: %v", name, err)
		}
		if !info.IsDir() {
			t.Fatalf("%s is not a directory", name)
		}
	}

	if _, err := os.Stat(server.Paths.ConfigFile); err != nil {
		t.Fatalf("config file missing: %v", err)
	}
	secretData, err := os.ReadFile(filepath.Join(server.Paths.Config, "secrets.yml"))
	if err != nil {
		t.Fatalf("secrets file missing: %v", err)
	}
	if !strings.Contains(string(secretData), "token: "+server.Config.Server.Token) || !strings.HasPrefix(server.Config.Server.Token, security.PrefixAdmin) {
		t.Fatalf("operator token was not persisted as an admin secret")
	}
	for _, value := range []string{server.Config.Server.Metrics.Auth.Tokens.Prometheus, server.Config.Server.Metrics.Auth.Tokens.Grafana, server.Config.Server.Metrics.Auth.Tokens.Loki} {
		if !strings.HasPrefix(value, "mtr_") || !strings.Contains(string(secretData), value) {
			t.Fatal("metrics credentials were not generated and persisted in secrets.yml")
		}
	}
	configData, err := os.ReadFile(server.Paths.ConfigFile)
	if err != nil {
		t.Fatalf("read server.yml: %v", err)
	}
	if strings.Contains(string(configData), server.Config.Server.Token) {
		t.Fatal("server.yml contains the operator token")
	}
	if strings.Contains(string(configData), server.Config.Server.Metrics.Auth.Tokens.Prometheus) || strings.Contains(string(configData), server.Config.Server.Metrics.Auth.Tokens.Grafana) || strings.Contains(string(configData), server.Config.Server.Metrics.Auth.Tokens.Loki) {
		t.Fatal("server.yml contains metrics credentials")
	}
	if server.firstRunOperatorToken != server.Config.Server.Token {
		t.Fatal("new operator token was not held for its one-time startup disclosure")
	}
	auditData, err := os.ReadFile(filepath.Join(server.Paths.Logs, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	if !strings.Contains(string(auditData), `"event":"config.secret_generated"`) || !strings.Contains(string(auditData), `"name":"server.operator_token"`) || strings.Contains(string(auditData), server.Config.Server.Token) {
		t.Fatal("secret-generation audit entry must contain only the key name, never the token")
	}
	server.announce(IO{Out: out, Err: io.Discard})
	if !strings.Contains(out.String(), "Admin token (shown once): "+server.Config.Server.Token) {
		t.Fatal("startup banner did not disclose the newly generated operator token")
	}
	server.announce(IO{Out: out, Err: io.Discard})
	if strings.Count(out.String(), "Admin token (shown once):") != 1 {
		t.Fatal("operator token was disclosed more than once")
	}
	if _, err := os.Stat(filepath.Join(server.Paths.Logs, "server.log")); err != nil {
		t.Fatalf("server log missing: %v", err)
	}
	if server.ServerDB == nil || server.UsersDB == nil {
		t.Fatalf("databases not opened")
	}
}

func TestStartBindsDNSOverUDPAndTCP(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	address := net.JoinHostPort(server.Config.DNSAddress(), strconv.Itoa(server.Config.DNS.Port))
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			request := new(mdns.Msg)
			request.SetQuestion("outside.example.", mdns.TypeA)
			response, _, err := (&mdns.Client{Net: network, Timeout: time.Second}).Exchange(request, address)
			if err != nil {
				t.Fatal(err)
			}
			if response.Rcode != mdns.RcodeRefused {
				t.Fatalf("DNS response code = %s, want REFUSED for an unhosted zone", mdns.RcodeToString[response.Rcode])
			}
		})
	}
}

// TestStartSensitiveDirectoriesAre0700 guards the PART 8 rule that key
// material directories are never group- or world-readable.
func TestStartSensitiveDirectoriesAre0700(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))

	for _, dir := range []string{server.Paths.SSL, server.Paths.Security} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Fatalf("%s mode = %o, want 700", dir, perm)
		}
	}
}

// TestStartWritesThePIDFile covers steps 11 and 12, and the container
// carve-out: inside a container no PID file is written at all.
func TestStartWritesThePIDFile(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))

	if pidfile.IsContainer() {
		if _, err := os.Stat(server.Paths.PIDFile); !os.IsNotExist(err) {
			t.Fatalf("a PID file was written inside a container")
		}
		return
	}

	data, err := os.ReadFile(server.Paths.PIDFile)
	if err != nil {
		t.Fatalf("reading the PID file: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("PID file does not hold a number: %q", data)
	}
	if pid != os.Getpid() {
		t.Fatalf("PID file holds %d, want %d", pid, os.Getpid())
	}
}

func TestStartSkipsPIDFileWhenDisabled(t *testing.T) {
	args := testArgs(t)
	configPath := filepath.Join(args[1], "server.yml")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(data), "server:\n", "server:\n  pidfile: false\n", 1)
	if err := os.WriteFile(configPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	server, _ := startForTest(t, args)
	if server.Config.Server.PIDFile {
		t.Fatal("server.pid_file = true, want false")
	}
	if _, err := os.Stat(server.Paths.PIDFile); !os.IsNotExist(err) {
		t.Fatalf("PID file exists when disabled: %v", err)
	}
}

// TestShutdownRemovesThePIDFile covers the teardown half of steps 11
// and 12 and confirms Shutdown is idempotent.
func TestShutdownRemovesThePIDFile(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	pidPath := server.Paths.PIDFile

	if err := server.Shutdown(); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("PID file survived shutdown: %v", err)
	}
	if err := server.Shutdown(); err != nil {
		t.Fatalf("second Shutdown() error = %v", err)
	}
}

// TestSetupTokenIsStoredHashedOnly is the security guard for the
// first-run token: the console gets the token, the database gets only
// its hash, and a second run issues nothing.
func TestSetupTokenIsStoredHashedOnly(t *testing.T) {
	args := testArgs(t)
	if err := os.Remove(filepath.Join(args[1], "server.yml")); err != nil {
		t.Fatal(err)
	}
	server, _ := startForTest(t, args)

	if !server.FirstRun {
		t.Fatalf("expected the first run to be detected")
	}
	if len(server.SetupToken) != security.SetupTokenLength {
		t.Fatalf("setup token length = %d, want %d characters", len(server.SetupToken), security.SetupTokenLength)
	}
	setupToken := server.SetupToken

	stored, err := security.ReadSetupTokenHash(filepath.Join(server.Paths.Config, security.SetupTokenFilename))
	if err != nil {
		t.Fatalf("reading the stored setup token file: %v", err)
	}
	if stored == setupToken {
		t.Fatalf("the setup token was stored in plaintext")
	}
	if stored != security.HashToken(setupToken) {
		t.Fatalf("stored value is not the token hash")
	}
	var output bytes.Buffer
	server.announce(IO{Out: &output, Err: io.Discard})
	if strings.Contains(output.String(), setupToken) || server.SetupToken != "" {
		t.Fatal("noninteractive startup retained or disclosed the setup token")
	}

	// The log files must never carry the token.
	for _, name := range []string{"server.log", "error.log", "security.log"} {
		data, err := os.ReadFile(filepath.Join(server.Paths.Logs, name))
		if err != nil {
			continue
		}
		if strings.Contains(string(data), setupToken) {
			t.Fatalf("%s leaked the setup token", name)
		}
	}

	if err := server.Shutdown(); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}

	// A second run over the same tree is not a first run.
	second, _ := startForTest(t, args)
	if second.FirstRun {
		t.Fatalf("the second run was treated as a first run")
	}
	if second.SetupToken != "" {
		t.Fatalf("the second run issued a setup token")
	}
}

func TestIncompleteSetupKeepsTokenUntilAdminCommit(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	if server.SetupToken == "" {
		t.Fatal("first startup did not create a pending setup token")
	}
	if _, err := database.ExecContext(context.Background(), server.UsersDB, database.TimeoutWrite,
		`INSERT INTO admins (username, email, password_hash, disabled, source) VALUES (?, ?, ?, 1, 'setup_pending')`,
		"disabled-primary", "disabled@example.test", "unused-test-hash"); err != nil {
		t.Fatalf("insert disabled primary admin: %v", err)
	}
	token, err := server.ensureSetupToken(context.Background())
	if err != nil {
		t.Fatalf("ensureSetupToken with a disabled primary admin: %v", err)
	}
	if token != "" {
		t.Fatal("an incomplete setup caused a second setup token to be issued")
	}
	if _, err := os.Stat(filepath.Join(server.Paths.Config, security.SetupTokenFilename)); err != nil {
		t.Fatalf("pending setup token was removed before setup completed: %v", err)
	}
	if _, err := database.ExecContext(context.Background(), server.UsersDB, database.TimeoutWrite,
		`UPDATE admins SET disabled = 0, source = 'local' WHERE username = ?`, "disabled-primary"); err != nil {
		t.Fatalf("activate primary admin: %v", err)
	}
	if token, err = server.ensureSetupToken(context.Background()); err != nil || token != "" {
		t.Fatalf("ensureSetupToken after setup completion = %q, %v; want empty token", token, err)
	}
	if _, err := os.Stat(filepath.Join(server.Paths.Config, security.SetupTokenFilename)); !os.IsNotExist(err) {
		t.Fatalf("pending setup token still exists after setup completed: %v", err)
	}
}

func TestServerBannerUsesResolvedHostAndSetupURL(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))
	server.FirstRun = true
	info := server.serverBannerInfo(io.Discard)
	if info.AppMode != server.Mode.GetAppModeString() {
		t.Fatalf("banner mode = %q, want %q", info.AppMode, server.Mode.GetAppModeString())
	}
	if _, err := time.Parse("January 02, 2006 at 15:04:05 MST", info.StartupDatetime); err != nil {
		t.Fatalf("startup timestamp %q does not match the banner format: %v", info.StartupDatetime, err)
	}
	if len(info.URLs) == 0 {
		t.Skip("the test environment has no resolved FQDN")
	}
	fqdn := server.URLVars.StartupFQDN()
	for _, raw := range info.URLs {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("resolved listener URL %q is invalid: %v", raw, err)
		}
		if parsed.Hostname() != strings.Trim(fqdn, "[]") {
			t.Fatalf("resolved listener URL %q uses host %q, want %q", raw, parsed.Hostname(), fqdn)
		}
	}
	if !strings.HasSuffix(info.SetupURL, server.Config.AdminBasePath()+"/setup") {
		t.Fatalf("setup URL %q does not use the configured admin path", info.SetupURL)
	}
	if !strings.HasPrefix(info.SetupURL, strings.TrimRight(info.URLs[0], "/")) {
		t.Fatalf("setup URL %q does not use the first resolved listener URL %q", info.SetupURL, info.URLs[0])
	}
	if server.SetupToken != "" && strings.Contains(info.SetupURL, server.SetupToken) {
		t.Fatal("setup token was included in the startup banner information")
	}
}

func TestContactWebhookSecretIsGeneratedAndPersisted(t *testing.T) {
	args := testArgs(t)
	configPath := filepath.Join(args[1], "server.yml")
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	contents = append(contents, []byte("contact:\n  admin:\n    webhooks:\n      telegram: https://hooks.example.test/telegram\n")...)
	if err := os.WriteFile(configPath, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	first, _ := startForTest(t, args)
	secret := first.Config.Contact.Admin.WebhookSecrets["telegram"]
	if secret == "" {
		t.Fatalf("startup did not generate the configured webhook signing secret: webhooks=%v unavailable=%t secrets=%s warnings=%v", first.Config.Server.Contact.Admin.Webhooks, first.Config.SecretsUnavailable(), first.Config.SecretsFile(), first.Config.Warnings())
	}
	secretData, err := os.ReadFile(filepath.Join(first.Paths.Config, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "telegram_secret: "+secret) {
		t.Fatal("webhook signing secret was not persisted in secrets.yml")
	}
	if err := first.Shutdown(); err != nil {
		t.Fatal(err)
	}
	second, _ := startForTest(t, args)
	if got := second.Config.Contact.Admin.WebhookSecrets["telegram"]; got != secret {
		t.Fatal("restart did not retain the webhook signing secret")
	}
}

// TestCLIOverridesBeatTheConfigFile covers the PART 12 precedence rule
// that a command-line flag wins over every other source.
func TestCLIOverridesBeatTheConfigFile(t *testing.T) {
	server, _ := startForTest(t, testArgs(t, "--address", "127.0.0.1", "--port", "8654", "--baseurl", "/dns"))

	if server.Config.Server.Listen != "127.0.0.1" {
		t.Fatalf("Listen = %q, want 127.0.0.1", server.Config.Server.Listen)
	}
	if server.Config.Server.Port != 8654 {
		t.Fatalf("Port = %d, want 8654", server.Config.Server.Port)
	}
	if server.Config.Server.BaseURL != "/dns" {
		t.Fatalf("BaseURL = %q, want /dns", server.Config.Server.BaseURL)
	}
}

// TestDualPortUsesTheHTTPPort confirms the "{http},{https}" form takes
// its first field as the HTTP port.
func TestDualPortUsesTheHTTPPort(t *testing.T) {
	server, _ := startForTest(t, testArgs(t, "--port", "8080,8443"))

	if server.Config.Server.Port != 8080 {
		t.Fatalf("Port = %d, want 8080", server.Config.Server.Port)
	}
}

// TestReopenLogsSurvivesRotation covers the SIGUSR1 handler end to end.
func TestReopenLogsSurvivesRotation(t *testing.T) {
	server, _ := startForTest(t, testArgs(t))

	live := filepath.Join(server.Paths.Logs, "server.log")
	moved := live + ".moved"
	if err := os.Rename(live, moved); err != nil {
		t.Fatalf("rotating the log aside: %v", err)
	}

	server.reopenLogs()
	server.dumpStatus()

	data, err := os.ReadFile(live)
	if err != nil {
		t.Fatalf("reading the reopened log: %v", err)
	}
	if !strings.Contains(string(data), "Status:") {
		t.Fatalf("the reopened log did not receive the status dump: %q", data)
	}
}

// TestHandleImmediateHelp covers the PHASE 1 flags that print and exit
// without starting anything.
func TestHandleImmediate(t *testing.T) {
	version.Set("1.2.3", "abc1234", "0", "redxt.us")

	tests := []struct {
		name     string
		args     []string
		wantDone bool
		wantCode int
		wantOut  string
	}{
		{name: "help", args: []string{"--help"}, wantDone: true, wantCode: ExitOK, wantOut: "Usage:"},
		{name: "version", args: []string{"--version"}, wantDone: true, wantCode: ExitOK, wantOut: "1.2.3"},
		{
			name:     "shell completions",
			args:     []string{"--shell", "completions", "bash"},
			wantDone: true,
			wantCode: ExitOK,
			wantOut:  "complete -F",
		},
		{name: "no immediate flag", args: nil, wantDone: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts, err := cli.Parse("redxt", tt.args, io.Discard)
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			var out strings.Builder
			code, done := handleImmediate(context.Background(), opts, "redxt", IO{Out: &out, Err: io.Discard})
			if done != tt.wantDone {
				t.Fatalf("done = %v, want %v", done, tt.wantDone)
			}
			if !tt.wantDone {
				return
			}
			if code != tt.wantCode {
				t.Fatalf("code = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(out.String(), tt.wantOut) {
				t.Fatalf("output = %q, want it to contain %q", out.String(), tt.wantOut)
			}
		})
	}
}

// TestRunRejectsAnUnknownFlag confirms a bad command line exits with
// the usage code rather than starting the server.
func TestRunRejectsAnUnknownFlag(t *testing.T) {
	code := Run(context.Background(), []string{"--not-a-flag"}, IO{Out: io.Discard, Err: io.Discard})
	if code != ExitUsage {
		t.Fatalf("Run() = %d, want %d", code, ExitUsage)
	}
}

func TestRunDaemonizesAfterPreparingStartupPaths(t *testing.T) {
	args := testArgs(t)
	configPath := filepath.Join(args[1], "server.yml")
	configData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	updated := strings.Replace(string(configData), "server:\n", "server:\n  daemonize: true\n", 1)
	if err := os.WriteFile(configPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	dropInDir := filepath.Join(args[1], "server.d")
	if err := os.MkdirAll(dropInDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropInDir, "10-startup.yml")
	if err := os.WriteFile(dropInPath, []byte("server:\n  daemonize: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pidPath := ""
	for index, arg := range args {
		if arg == "--pid" && index+1 < len(args) {
			pidPath = args[index+1]
			break
		}
	}
	if pidPath == "" {
		t.Fatal("test arguments are missing --pid")
	}

	previousDaemonize := daemonizeProcess
	previousManager := serviceManagerDetector
	previousChild := daemonChildDetector
	daemonizeProcess = func() (int, error) {
		if _, err := os.Stat(args[1]); err != nil {
			t.Fatalf("config directory preparation did not finish before daemonization: %v", err)
		}
		if info, err := os.Stat(dropInDir); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("drop-in directory mode before daemonization = %v, %v", info, err)
		}
		if info, err := os.Stat(dropInPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("drop-in file mode before daemonization = %v, %v", info, err)
		}
		if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
			t.Fatalf("PID file was touched before daemonization: %v", err)
		}
		return 731, nil
	}
	serviceManagerDetector = func() string { return "manual" }
	daemonChildDetector = func() bool { return false }
	t.Cleanup(func() {
		daemonizeProcess = previousDaemonize
		serviceManagerDetector = previousManager
		daemonChildDetector = previousChild
	})

	var out strings.Builder
	if code := Run(context.Background(), args, IO{Out: &out, Err: io.Discard}); code != ExitOK {
		t.Fatalf("Run() = %d, want successful daemon parent exit", code)
	}
	if !strings.Contains(out.String(), "Daemon started with PID 731") {
		t.Fatalf("daemon start output = %q", out.String())
	}
}

// TestRunStopsOnACancelledContext drives the full sequence and confirms
// step 21 unblocks and tears down cleanly. The context is cancelled from
// the readiness hook so the cancellation lands on the main loop rather
// than on a half-built subsystem.
func TestRunStopsOnACancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var pidPath string
	previous := readyHook
	readyHook = func(server *Server) {
		pidPath = server.Paths.PIDFile
		cancel()
	}
	t.Cleanup(func() { readyHook = previous })

	var out strings.Builder
	code := Run(ctx, testArgs(t), IO{Out: &out, Err: io.Discard})
	if code != ExitOK {
		t.Fatalf("Run() = %d, want %d (output %q)", code, ExitOK, out.String())
	}
	if pidPath == "" {
		t.Fatalf("the sequence never reached step 21")
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("PID file survived the shutdown: %v", err)
	}
}

func TestRunExitsWithRestartCodeWhenRequested(t *testing.T) {
	previous := readyHook
	restoreRan := false
	readyHook = func(server *Server) {
		server.restoreRequested <- func() error { restoreRan = true; return nil }
	}
	t.Cleanup(func() { readyHook = previous })

	code := Run(context.Background(), testArgs(t), IO{Out: io.Discard, Err: io.Discard})
	if code != ExitRestart {
		t.Fatalf("Run() = %d, want restart code %d", code, ExitRestart)
	}
	if !restoreRan {
		t.Fatal("queued restore action did not run after shutdown")
	}
}

func TestRunExitsWithRestartCodeForStagedUpdate(t *testing.T) {
	previous := readyHook
	readyHook = func(server *Server) {
		server.restartRequested <- struct{}{}
	}
	t.Cleanup(func() { readyHook = previous })

	code := Run(context.Background(), testArgs(t), IO{Out: io.Discard, Err: io.Discard})
	if code != ExitRestart {
		t.Fatalf("Run() = %d, want restart code %d", code, ExitRestart)
	}
}

// TestRunFailsOnACancelledContext confirms a context that is already
// cancelled before the sequence starts is a startup failure rather than
// a clean exit: the database work it carries cannot complete.
func TestRunFailsOnACancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	code := Run(ctx, testArgs(t), IO{Out: io.Discard, Err: io.Discard})
	if code != ExitFailure {
		t.Fatalf("Run() = %d, want %d", code, ExitFailure)
	}
}

func TestStartServesHealthInDatabaseMaintenance(t *testing.T) {
	args := testArgs(t)
	configIndex := -1
	dataIndex := -1
	for index, arg := range args {
		if arg == "--config" {
			configIndex = index + 1
		}
		if arg == "--data" {
			dataIndex = index + 1
		}
	}
	if configIndex < 0 || configIndex >= len(args) || dataIndex < 0 || dataIndex >= len(args) {
		t.Fatal("test arguments are missing --config or --data")
	}
	configFile := filepath.Join(args[configIndex], "server.yml")
	contents := "dns:\n  enabled: false\nserver:\n  port: 0\n"
	if err := os.WriteFile(configFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write short-retry config: %v", err)
	}
	databaseDir := filepath.Join(args[dataIndex], "db")
	if err := os.MkdirAll(databaseDir, 0o700); err != nil {
		t.Fatalf("create database directory: %v", err)
	}
	if err := os.Mkdir(filepath.Join(databaseDir, database.ServerDBFile), 0o700); err != nil {
		t.Fatalf("block database file path: %v", err)
	}

	opts, err := cli.Parse("redxt", args, io.Discard)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	running, err := Start(context.Background(), opts, IO{Out: io.Discard, Err: io.Discard})
	if err != nil {
		t.Fatalf("Start should keep HTTP available in database maintenance: %v", err)
	}
	t.Cleanup(func() { _ = running.Shutdown() })
	if !running.databaseMaintenance.Load() {
		t.Fatal("database failure did not enter maintenance state")
	}
	urls := running.HTTP.URLs()
	if len(urls) == 0 {
		t.Fatal("HTTP listener did not start")
	}
	request, err := http.NewRequest(http.MethodGet, urls[0]+"/server/healthz", nil)
	if err != nil {
		t.Fatalf("build health request: %v", err)
	}
	request.Header.Set("Accept", "text/html")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("GET health: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("health status = %d, want %d", response.StatusCode, http.StatusServiceUnavailable)
	}
	if !strings.Contains(response.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("health content type = %q, want HTML browser response", response.Header.Get("Content-Type"))
	}
	maintenanceRequest, err := http.NewRequest(http.MethodGet, urls[0]+running.Config.AdminBasePath(), nil)
	if err != nil {
		t.Fatalf("build maintenance dashboard request: %v", err)
	}
	maintenanceResponse, err := http.DefaultClient.Do(maintenanceRequest)
	if err != nil {
		t.Fatalf("GET maintenance dashboard: %v", err)
	}
	maintenanceBody, err := io.ReadAll(maintenanceResponse.Body)
	_ = maintenanceResponse.Body.Close()
	if err != nil {
		t.Fatalf("read maintenance dashboard: %v", err)
	}
	if maintenanceResponse.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(maintenanceBody), "Maintenance mode") || !strings.Contains(string(maintenanceBody), "Suggested checks") {
		t.Fatalf("maintenance dashboard = %d %s", maintenanceResponse.StatusCode, maintenanceBody)
	}
	maintenanceHTML := string(maintenanceBody)
	for _, expected := range []string{"database_connection", "Database connection failed", "Reason", "Message", "Since", "Automatic recovery is enabled", "local CLI", `<footer class="admin-footer">`} {
		if !strings.Contains(maintenanceHTML, expected) {
			t.Errorf("maintenance dashboard is missing %q: %s", expected, maintenanceHTML)
		}
	}
	for _, forbidden := range []string{"<nav", "site-footer", "admin-sidebar", "server.yml", "secrets.yml"} {
		if strings.Contains(maintenanceHTML, forbidden) {
			t.Errorf("maintenance dashboard includes forbidden shell/config content %q", forbidden)
		}
	}
	postRequest, err := http.NewRequest(http.MethodPost, urls[0]+running.Config.AdminBasePath(), strings.NewReader("action=restore"))
	if err != nil {
		t.Fatalf("build maintenance POST request: %v", err)
	}
	postResponse, err := http.DefaultClient.Do(postRequest)
	if err != nil {
		t.Fatalf("POST maintenance dashboard: %v", err)
	}
	_ = postResponse.Body.Close()
	if postResponse.StatusCode != http.StatusServiceUnavailable || postResponse.Header.Get("X-Maintenance-Mode") != "true" {
		t.Fatalf("maintenance POST status/header = %d/%q, want %d/true", postResponse.StatusCode, postResponse.Header.Get("X-Maintenance-Mode"), http.StatusServiceUnavailable)
	}
	styleRequest, err := http.NewRequest(http.MethodGet, urls[0]+"/static/css/maintenance.css?v="+version.AssetStamp(), nil)
	if err != nil {
		t.Fatalf("build maintenance stylesheet request: %v", err)
	}
	styleResponse, err := http.DefaultClient.Do(styleRequest)
	if err != nil {
		t.Fatalf("GET maintenance stylesheet: %v", err)
	}
	styleBody, err := io.ReadAll(styleResponse.Body)
	_ = styleResponse.Body.Close()
	if err != nil {
		t.Fatalf("read maintenance stylesheet: %v", err)
	}
	if styleResponse.StatusCode != http.StatusOK || !strings.Contains(styleResponse.Header.Get("Content-Type"), "text/css") || !strings.Contains(string(styleBody), ".maintenance") {
		t.Fatalf("maintenance stylesheet = %d %q %s", styleResponse.StatusCode, styleResponse.Header.Get("Content-Type"), styleBody)
	}
	jsonRequest, err := http.NewRequest(http.MethodGet, urls[0]+"/server/healthz", nil)
	if err != nil {
		t.Fatalf("build JSON health request: %v", err)
	}
	jsonRequest.Header.Set("Accept", "application/json")
	jsonResponse, err := http.DefaultClient.Do(jsonRequest)
	if err != nil {
		t.Fatalf("GET JSON health: %v", err)
	}
	jsonBody, err := io.ReadAll(jsonResponse.Body)
	_ = jsonResponse.Body.Close()
	if err != nil {
		t.Fatalf("read JSON health response: %v", err)
	}
	if jsonResponse.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(jsonBody), `"reason": "database_connection"`) || !strings.Contains(string(jsonBody), `"self_healing": {`) {
		t.Fatalf("maintenance health response = %d %s", jsonResponse.StatusCode, jsonBody)
	}
	writeRequest, err := http.NewRequest(http.MethodPost, urls[0]+"/api/v1/users", nil)
	if err != nil {
		t.Fatalf("build write request: %v", err)
	}
	writeResponse, err := http.DefaultClient.Do(writeRequest)
	if err != nil {
		t.Fatalf("POST during maintenance: %v", err)
	}
	defer func() { _ = writeResponse.Body.Close() }()
	if writeResponse.StatusCode != http.StatusServiceUnavailable || writeResponse.Header.Get("X-Maintenance-Mode") != "true" || writeResponse.Header.Get("Retry-After") != "30" {
		t.Fatalf("maintenance write response = status %d, maintenance %q, retry %q", writeResponse.StatusCode, writeResponse.Header.Get("X-Maintenance-Mode"), writeResponse.Header.Get("Retry-After"))
	}
	writeBody, err := io.ReadAll(writeResponse.Body)
	if err != nil {
		t.Fatalf("read maintenance write response: %v", err)
	}
	if !strings.Contains(string(writeBody), `"error": "MAINTENANCE"`) || !strings.Contains(string(writeBody), `"reason": "database_connection"`) {
		t.Fatalf("maintenance write response body = %s", writeBody)
	}
	if err := os.Remove(filepath.Join(databaseDir, database.ServerDBFile)); err != nil {
		t.Fatalf("remove database path blocker: %v", err)
	}
	deadline := time.Now().Add(45 * time.Second)
	for running.databaseMaintenance.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if running.databaseMaintenance.Load() {
		t.Fatal("database self-healing did not leave maintenance mode after the database became writable")
	}
	request, err = http.NewRequest(http.MethodGet, urls[0]+"/server/healthz", nil)
	if err != nil {
		t.Fatalf("build recovered health request: %v", err)
	}
	request.Header.Set("Accept", "application/json")
	response, err = http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("GET recovered health: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("recovered health status = %d, want %d", response.StatusCode, http.StatusOK)
	}
}

func TestStartKeepsDataWhenResetDatabaseIsUnavailable(t *testing.T) {
	args := testArgs(t)
	configIndex := slices.Index(args, "--config")
	dataIndex := slices.Index(args, "--data")
	if configIndex < 0 || configIndex+1 >= len(args) || dataIndex < 0 || dataIndex+1 >= len(args) {
		t.Fatal("test arguments are missing --config or --data")
	}
	configFile := filepath.Join(args[configIndex+1], "server.yml")
	contents, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatalf("read test config: %v", err)
	}
	contents = []byte(strings.Replace(string(contents), "server:\n", "server:\n  spec_version: \"0\"\n", 1))
	contents = append(contents, []byte("db:\n  driver: postgres\n  host: 127.0.0.1\n  port: 1\n  name: redxt\n")...)
	if err := os.WriteFile(configFile, contents, 0o600); err != nil {
		t.Fatalf("write stale remote config: %v", err)
	}
	marker := filepath.Join(args[dataIndex+1], "reset-preserved.txt")
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatalf("create data directory: %v", err)
	}
	if err := os.WriteFile(marker, []byte("preserve until every configured database is reachable"), 0o600); err != nil {
		t.Fatalf("write data marker: %v", err)
	}

	opts, err := cli.Parse("redxt", args, io.Discard)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	running, err := Start(context.Background(), opts, IO{Out: io.Discard, Err: io.Discard})
	if err != nil {
		t.Fatalf("Start should keep HTTP available in database maintenance: %v", err)
	}
	t.Cleanup(func() { _ = running.Shutdown() })
	if !running.databaseMaintenance.Load() {
		t.Fatal("unavailable configured database did not enter maintenance state")
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "preserve until every configured database is reachable" {
		t.Fatalf("reset changed application data before all databases were reachable: data=%q err=%v", data, err)
	}
	resetConfig, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatalf("read config after unavailable database: %v", err)
	}
	if !strings.Contains(string(resetConfig), "spec_version: \"0\"") {
		t.Fatalf("reset advanced the config marker despite an unavailable database:\n%s", resetConfig)
	}
}

func TestMaintenanceHealthDisablesSelfHealingWhenAttemptsAreExhausted(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Maintenance.SelfHealing.MaxAttempts = 1
	server := &Server{Config: cfg}
	server.enterDatabaseMaintenance()
	state := server.maintenanceHealth()
	if state == nil || state.SelfHealing.Enabled || !state.SelfHealing.Exhausted || state.SelfHealing.NextAttempt != nil {
		t.Fatalf("exhausted maintenance state = %+v, want disabled and exhausted with no next attempt", state)
	}
}

func TestMaintenancePageLocalizesCountsAndTimestamps(t *testing.T) {
	t.Setenv("TZ", "America/Los_Angeles")
	cfg := config.DefaultConfig()
	cfg.Server.I18n.Enabled = true
	cfg.Contact.Admin.Email = ""
	stamp := time.Date(2026, time.January, 5, 12, 3, 4, 0, time.UTC)
	lastAttempt := stamp.Add(-time.Minute)
	nextAttempt := stamp.Add(time.Minute)
	state := &health.MaintenanceInfo{
		Reason: "database_connection", Message: "Database connection failed", Since: stamp,
		SelfHealing: health.SelfHealingInfo{Enabled: true, Attempts: 1234, LastAttempt: &lastAttempt, NextAttempt: &nextAttempt},
	}
	handler, err := newDatabaseMaintenancePanel(cfg, func() *health.MaintenanceInfo { return state })
	if err != nil {
		t.Fatalf("new maintenance panel: %v", err)
	}
	request := func(host string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/?lang=de", nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	for _, test := range []struct {
		host, display string
	}{
		{host: "redxt.onion", display: "05.01.2026 12:03:04 UTC"},
		{host: "example.test", display: "05.01.2026 04:03:04 PST"},
	} {
		response := request(test.host)
		body := response.Body.String()
		if response.Code != http.StatusServiceUnavailable || !strings.Contains(body, "1.234") || !strings.Contains(body, test.display) || !strings.Contains(body, "datetime=\"2026-01-05T12:03:04Z\"") {
			t.Errorf("maintenance page for %s = %d %s; want localized count, %q, and canonical UTC datetime", test.host, response.Code, body, test.display)
		}
		if !strings.Contains(body, i18n.Translate("de", "maintenance.contact_unavailable")) {
			t.Errorf("maintenance page for %s omits the localized missing-contact notice", test.host)
		}
	}
	cfg.Contact.Admin.Email = "private@example.test"
	configuredContact := request("example.test")
	if strings.Contains(configuredContact.Body.String(), i18n.Translate("de", "maintenance.contact_unavailable")) || strings.Contains(configuredContact.Body.String(), "private@example.test") {
		t.Fatal("maintenance page showed the contact notice or exposed a configured email address")
	}
}
