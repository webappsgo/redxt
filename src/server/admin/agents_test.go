package admin

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func createTestAdmin(t *testing.T, svc *Service, serverDB *database.DB) Admin {
	t.Helper()
	ctx := context.Background()
	setup := seedSetupToken(t, serverDB)
	admin, err := svc.CompleteSetup(ctx, setup, "site-manager", "admin@example.test", "correct horse battery staple")
	if err != nil {
		t.Fatalf("CompleteSetup: %v", err)
	}
	return admin
}

func TestAgentConnectionCommandKeepsTokenOutOfProcessArguments(t *testing.T) {
	got := AgentConnectionCommand("https://agent.example.test/base", "adm_secret-value")
	want := `printf '%s\n' 'adm_secret-value' | 'redxt-agent' --server 'https://agent.example.test/base' --token-file -`
	if got != want {
		t.Fatalf("AgentConnectionCommand() = %q, want %q", got, want)
	}
	if strings.Contains(got, "--token adm_secret-value") {
		t.Fatalf("agent token appears in process arguments: %s", got)
	}
	quoted := AgentConnectionCommand("https://agent.example.test/o'neil", "adm_secret-value")
	if !strings.Contains(quoted, `--server 'https://agent.example.test/o'\''neil'`) {
		t.Fatalf("server URL is not safely quoted: %s", quoted)
	}
	powershell := AgentPowerShellConnectionCommand("https://agent.example.test/o'neil", "adm_secret-value")
	wantPowerShell := `'adm_secret-value' | & 'redxt-agent.exe' --server 'https://agent.example.test/o''neil' --token-file -`
	if powershell != wantPowerShell || strings.Contains(powershell, "--token adm_secret-value") {
		t.Fatalf("AgentPowerShellConnectionCommand() = %q, want %q", powershell, wantPowerShell)
	}
	orgCommand := OrgAgentConnectionCommand("https://agent.example.test/base", "org_secret", "acme-team")
	if !strings.HasSuffix(orgCommand, "--org 'acme-team'") || strings.Contains(orgCommand, "--token org_secret") {
		t.Fatalf("OrgAgentConnectionCommand() = %q", orgCommand)
	}
	orgPowerShell := OrgAgentPowerShellConnectionCommand("https://agent.example.test/base", "org_secret", "acme-team")
	if !strings.HasSuffix(orgPowerShell, "--org 'acme-team'") || strings.Contains(orgPowerShell, "--token org_secret") {
		t.Fatalf("OrgAgentPowerShellConnectionCommand() = %q", orgPowerShell)
	}
}

func TestAdminAgentRegistrationHeartbeatAndReport(t *testing.T) {
	svc, serverDB := newTestService(t)
	admin := createTestAdmin(t, svc, serverDB)
	ctx := context.Background()
	agentToken, err := svc.CreateAgentToken(ctx, admin.ID, "edge", []string{"staged"})
	if err != nil {
		t.Fatalf("CreateAgentToken: %v", err)
	}
	if agentToken.Expires.Before(time.Now().Add(23*time.Hour)) || agentToken.Expires.After(time.Now().Add(25*time.Hour)) {
		t.Fatalf("agent token expiry = %s, want about 24 hours", agentToken.Expires)
	}
	if got := security.TokenPrefixDisplay(agentToken.Secret); got != "adm_"+agentToken.Secret[4:8] {
		t.Fatalf("token prefix = %q, want owner-prefixed token display", got)
	}
	var tokenID int64
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&tokenID) },
		`SELECT id FROM tokens WHERE token_hash = ? AND scope = 'agent'`, security.HashToken(agentToken.Secret)); err != nil {
		t.Fatalf("find agent token: %v", err)
	}
	var pendingAgentID, pendingStatus, pendingTags string
	if err := database.QueryRowContext(ctx, serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&pendingAgentID, &pendingStatus, &pendingTags) },
		`SELECT id, status, tags FROM agents WHERE token_id = ?`, tokenID); err != nil {
		t.Fatalf("find pending agent: %v", err)
	}
	if pendingAgentID != agentToken.AgentID || pendingStatus != "pending" || pendingTags != `["staged"]` {
		t.Fatalf("pending agent = %q, %q, %q", pendingAgentID, pendingStatus, pendingTags)
	}
	pending, err := svc.AgentByID(ctx, pendingAgentID)
	if err != nil || pending.Status != "pending" || pending.Health != "warn" {
		t.Fatalf("pending agent state = %+v, error = %v", pending, err)
	}
	if _, err := svc.HeartbeatAdminAgent(ctx, tokenID, AgentHeartbeat{IntervalSeconds: 60}, "192.0.2.1:1"); !errors.Is(err, ErrAgentNotFound) {
		t.Fatalf("pending heartbeat error = %v, want ErrAgentNotFound", err)
	}
	registration := AgentRegistration{
		Hostname: "edge-01.example.test", OS: "linux", Arch: "amd64", Version: "1.2.3", IntervalSeconds: 60,
		Tags: []string{"production", "dns"}, DisplayName: "edge-01",
	}
	agent, err := svc.RegisterAdminAgent(ctx, tokenID, registration, "192.0.2.10:4321")
	if err != nil {
		t.Fatalf("RegisterAdminAgent: %v", err)
	}
	if agent.ID == "" || agent.Name != "edge-01" || agent.Status != "online" || agent.IPAddress != "192.0.2.10" || agent.TokenID != tokenID {
		t.Fatalf("registered agent = %+v", agent)
	}
	if _, err := svc.RegisterAdminAgent(ctx, tokenID, registration, "192.0.2.10:4321"); !errors.Is(err, ErrAgentConflict) {
		t.Fatalf("second registration error = %v, want ErrAgentConflict", err)
	}
	_, encryptionPublicKey, err := security.GenerateAgentEncryptionKeyPair()
	if err != nil {
		t.Fatalf("GenerateAgentEncryptionKeyPair: %v", err)
	}
	encodedEncryptionPublicKey := base64.RawURLEncoding.EncodeToString(encryptionPublicKey)
	updated, err := svc.HeartbeatAdminAgent(ctx, tokenID, AgentHeartbeat{UptimeSeconds: 90, IntervalSeconds: 45, Version: "1.2.4", UpdateRequired: "1.3.0", PolicyState: "key_unknown", NetworkAddresses: []string{"192.168.2.10", "fe80::2", "192.168.2.10"}, PublicAddresses: []string{"8.8.8.8", "2606:4700:4700::1111"}, InstructionPublicKey: encodedEncryptionPublicKey}, "2001:db8::1")
	if err != nil {
		t.Fatalf("HeartbeatAdminAgent: %v", err)
	}
	if updated.UptimeSeconds != 90 || updated.IntervalSeconds != 45 || updated.Version != "1.2.4" || updated.IPAddress != "2001:db8::1" || updated.UpdateRequired != "1.3.0" || updated.PolicyState != "key_unknown" || updated.Health != "warn" || !slices.Equal(updated.NetworkAddresses, []string{"192.168.2.10", "fe80::2"}) || !slices.Equal(updated.PublicAddresses, []string{"2606:4700:4700::1111", "8.8.8.8"}) {
		t.Fatalf("heartbeat result = %+v", updated)
	}
	var storedInstructionKey string
	if err := database.QueryRowContext(ctx, serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&storedInstructionKey) },
		`SELECT instruction_public_key FROM agents WHERE id = ?`, agent.ID); err != nil || storedInstructionKey != encodedEncryptionPublicKey {
		t.Fatalf("stored agent instruction key = %q, error = %v", storedInstructionKey, err)
	}
	if _, err := svc.HeartbeatAdminAgent(ctx, tokenID, AgentHeartbeat{IntervalSeconds: 60, NetworkAddresses: []string{"127.0.0.1"}}, ""); !errors.Is(err, ErrAgentInvalid) {
		t.Fatalf("loopback network address error = %v, want ErrAgentInvalid", err)
	}
	if _, err := svc.HeartbeatAdminAgent(ctx, tokenID, AgentHeartbeat{UptimeSeconds: 90, IntervalSeconds: 45, PolicyState: "invalid"}, ""); !errors.Is(err, ErrAgentInvalid) {
		t.Fatalf("invalid policy state error = %v, want ErrAgentInvalid", err)
	}
	reset, err := svc.HeartbeatAdminAgent(ctx, tokenID, AgentHeartbeat{UptimeSeconds: 90, IntervalSeconds: 45}, "")
	if err != nil || reset.PolicyState != "ok" || !slices.Equal(reset.NetworkAddresses, []string{"192.168.2.10", "fe80::2"}) {
		t.Fatalf("omitted policy state = %+v, error = %v; want ok", reset, err)
	}
	percent := 12.5
	used, total := int64(10), int64(100)
	sample := AgentMetric{RecordedAt: time.Now().UTC(), CPUPercent: &percent, MemoryUsedBytes: &used, MemoryTotalBytes: &total,
		CustomMetrics: map[string]any{"dns_queries": 42}}
	samples := make([]AgentMetric, 101)
	for i := range samples {
		samples[i] = sample
	}
	if err := svc.ReportAdminAgent(ctx, tokenID, samples, "2001:db8::1"); err != nil {
		t.Fatalf("ReportAdminAgent: %v", err)
	}
	var count int
	if err := database.QueryRowContext(ctx, serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&count) },
		`SELECT COUNT(*) FROM agent_metrics WHERE agent_id = ?`, agent.ID); err != nil || count != len(samples) {
		t.Fatalf("agent metric count = %d, want %d, error = %v", count, len(samples), err)
	}
	if err := svc.ReportAdminAgent(ctx, tokenID, make([]AgentMetric, maxAgentReportSamples+1), "2001:db8::1"); !errors.Is(err, ErrAgentInvalid) {
		t.Fatalf("oversized agent report error = %v, want ErrAgentInvalid", err)
	}
	if _, err := database.ExecContext(ctx, serverDB, database.TimeoutWrite,
		`UPDATE agent_metrics SET recorded_at = ? WHERE agent_id = ?`, database.FormatTime(time.Now().UTC().Add(-2*time.Minute)), agent.ID); err != nil {
		t.Fatalf("age agent sample: %v", err)
	}
	aged, err := svc.AgentByID(ctx, agent.ID)
	if err != nil || aged.Health != "good" {
		t.Fatalf("sample age under 3 heartbeat intervals should be good: health=%q error=%v", aged.Health, err)
	}
	if _, err := database.ExecContext(ctx, serverDB, database.TimeoutWrite,
		`UPDATE agent_metrics SET recorded_at = ? WHERE agent_id = ?`, database.FormatTime(time.Now().UTC().Add(-3*time.Minute)), agent.ID); err != nil {
		t.Fatalf("age agent sample past interval threshold: %v", err)
	}
	aged, err = svc.AgentByID(ctx, agent.ID)
	if err != nil || aged.Health != "warn" {
		t.Fatalf("sample age over 3 heartbeat intervals should warn: health=%q error=%v", aged.Health, err)
	}
	if _, err := database.ExecContext(ctx, serverDB, database.TimeoutWrite,
		`UPDATE agent_metrics SET recorded_at = ? WHERE agent_id = ?`, database.FormatTime(time.Now().UTC()), agent.ID); err != nil {
		t.Fatalf("restore agent sample time: %v", err)
	}
	listed, err := svc.ListAdminAgents(ctx)
	if err != nil || len(listed) != 1 || listed[0].ID != agent.ID || listed[0].Health != "good" {
		t.Fatalf("ListAdminAgents = %#v, error = %v", listed, err)
	}
}

func TestNormalizeAgentNetworkAddresses(t *testing.T) {
	got, err := normalizeAgentNetworkAddresses([]string{"fe80::1", "192.168.2.10", "192.168.2.10"})
	if err != nil {
		t.Fatalf("normalizeAgentNetworkAddresses: %v", err)
	}
	if !slices.Equal(got, []string{"192.168.2.10", "fe80::1"}) {
		t.Fatalf("normalized addresses = %v", got)
	}
	for _, address := range []string{"127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "224.0.0.1", "not-an-ip"} {
		if _, err := normalizeAgentNetworkAddresses([]string{address}); !errors.Is(err, ErrAgentInvalid) {
			t.Errorf("normalizeAgentNetworkAddresses(%q) error = %v, want ErrAgentInvalid", address, err)
		}
	}
	tooMany := make([]string, maxAgentNetworkAddresses+1)
	for i := range tooMany {
		tooMany[i] = "192.168.2.10"
	}
	if _, err := normalizeAgentNetworkAddresses(tooMany); !errors.Is(err, ErrAgentInvalid) {
		t.Fatalf("oversized address list error = %v, want ErrAgentInvalid", err)
	}
}

func TestEncodeAgentPublicAddresses(t *testing.T) {
	for _, address := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		if _, err := encodeAgentPublicAddresses([]string{address}); err != nil {
			t.Fatalf("encodeAgentPublicAddresses(%q): %v", address, err)
		}
	}
	duplicate, err := encodeAgentPublicAddresses([]string{"8.8.8.8", "8.8.8.8"})
	if err != nil || duplicate != `["8.8.8.8"]` {
		t.Fatalf("duplicate public IPv4 addresses = %v, error = %v; want one canonical address", duplicate, err)
	}
	got, err := encodeAgentPublicAddresses([]string{"8.8.8.8", "2001:4860:4860::8888"})
	if err != nil {
		t.Fatalf("encodeAgentPublicAddresses: %v", err)
	}
	if got != `["2001:4860:4860::8888","8.8.8.8"]` {
		t.Fatalf("encoded public addresses = %v", got)
	}
	for _, addresses := range [][]string{
		{"192.168.2.1"},
		{"127.0.0.1"},
		{"::1"},
		{"not-an-ip"},
		{"8.8.8.8", "1.1.1.1"},
		{"2001:4860:4860::8888", "2606:4700:4700::1111"},
	} {
		if _, err := encodeAgentPublicAddresses(addresses); !errors.Is(err, ErrAgentInvalid) {
			t.Errorf("encodeAgentPublicAddresses(%v) error = %v, want ErrAgentInvalid", addresses, err)
		}
	}
}

func TestCreateAgentTokenAndRegistrationValidation(t *testing.T) {
	svc, serverDB := newTestService(t)
	admin := createTestAdmin(t, svc, serverDB)
	if _, err := svc.CreateAgentToken(context.Background(), admin.ID, "", nil); err != nil {
		t.Fatalf("generated agent name: %v", err)
	}
	if err := validateAgentRegistration(AgentRegistration{Hostname: "bad host", OS: "linux", Arch: "amd64", Version: "1", IntervalSeconds: 60}); !errors.Is(err, ErrAgentInvalid) {
		t.Fatalf("invalid hostname error = %v, want ErrAgentInvalid", err)
	}
	if err := validateAgentRegistration(AgentRegistration{Hostname: "agent.example.test", OS: "linux", Arch: "amd64", Version: "1", IntervalSeconds: 60, InstructionPublicKey: "invalid"}); !errors.Is(err, ErrAgentInvalid) {
		t.Fatalf("invalid instruction public key error = %v, want ErrAgentInvalid", err)
	}
	if err := validateAgentMetric(AgentMetric{RecordedAt: time.Now(), CPUPercent: func() *float64 { value := 101.0; return &value }()}, time.Now()); !errors.Is(err, ErrAgentInvalid) {
		t.Fatalf("out-of-range metric error = %v, want ErrAgentInvalid", err)
	}
}
