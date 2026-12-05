package admin

import (
	"context"
	"database/sql"
	"errors"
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
	updated, err := svc.HeartbeatAdminAgent(ctx, tokenID, AgentHeartbeat{UptimeSeconds: 90, IntervalSeconds: 45, Version: "1.2.4"}, "2001:db8::1")
	if err != nil {
		t.Fatalf("HeartbeatAdminAgent: %v", err)
	}
	if updated.UptimeSeconds != 90 || updated.IntervalSeconds != 45 || updated.Version != "1.2.4" || updated.IPAddress != "2001:db8::1" {
		t.Fatalf("heartbeat result = %+v", updated)
	}
	percent := 12.5
	used, total := int64(10), int64(100)
	sample := AgentMetric{RecordedAt: time.Now().UTC(), CPUPercent: &percent, MemoryUsedBytes: &used, MemoryTotalBytes: &total,
		CustomMetrics: map[string]any{"dns_queries": 42}}
	if err := svc.ReportAdminAgent(ctx, tokenID, []AgentMetric{sample}, "2001:db8::1"); err != nil {
		t.Fatalf("ReportAdminAgent: %v", err)
	}
	var count int
	if err := database.QueryRowContext(ctx, serverDB, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&count) },
		`SELECT COUNT(*) FROM agent_metrics WHERE agent_id = ?`, agent.ID); err != nil || count != 1 {
		t.Fatalf("agent metric count = %d, error = %v", count, err)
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

func TestCreateAgentTokenAndRegistrationValidation(t *testing.T) {
	svc, serverDB := newTestService(t)
	admin := createTestAdmin(t, svc, serverDB)
	if _, err := svc.CreateAgentToken(context.Background(), admin.ID, "", nil); err != nil {
		t.Fatalf("generated agent name: %v", err)
	}
	if err := validateAgentRegistration(AgentRegistration{Hostname: "bad host", OS: "linux", Arch: "amd64", Version: "1", IntervalSeconds: 60}); !errors.Is(err, ErrAgentInvalid) {
		t.Fatalf("invalid hostname error = %v, want ErrAgentInvalid", err)
	}
	if err := validateAgentMetric(AgentMetric{RecordedAt: time.Now(), CPUPercent: func() *float64 { value := 101.0; return &value }()}, time.Now()); !errors.Is(err, ErrAgentInvalid) {
		t.Fatalf("out-of-range metric error = %v, want ErrAgentInvalid", err)
	}
}
