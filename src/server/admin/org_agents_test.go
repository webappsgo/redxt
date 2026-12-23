package admin

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestOrgAgentCRUDKeepsTokenSecretAndAssignmentsScoped(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	var ownerID, orgID, zoneID int64
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&ownerID)
	}, `INSERT INTO users (username,email,password_hash) VALUES ('org-agent-owner','org-agent@example.test','test') RETURNING id`); err != nil {
		t.Fatalf("insert org owner: %v", err)
	}
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&orgID)
	}, `INSERT INTO organizations (slug,name,owner_id) VALUES ('agent-team','Agent Team',?) RETURNING id`, ownerID); err != nil {
		t.Fatalf("insert org: %v", err)
	}
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&zoneID)
	}, `INSERT INTO zones (org_id,name) VALUES (?,'example.test') RETURNING id`, orgID); err != nil {
		t.Fatalf("insert zone: %v", err)
	}
	created, err := svc.CreateOrgAgent(ctx, orgID, ownerID, OrgAgentInput{
		Name: "edge-dns", Tags: []string{"production"}, ZoneScope: "selected", ZoneIDs: []int64{zoneID}, RegistrationWindow: "1h",
	})
	if err != nil {
		t.Fatalf("CreateOrgAgent: %v", err)
	}
	if len(created.Token) < 5 || created.Token[:4] != "org_" || created.Agent.ID == "" || created.Agent.Status != "pending" {
		t.Fatalf("created agent = %#v", created)
	}
	var tokenHash, tokenScope, tokenOwner string
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&tokenHash, &tokenScope, &tokenOwner)
	}, `SELECT token_hash,scope,owner_type FROM tokens WHERE agent_id=?`, created.Agent.ID); err != nil {
		t.Fatalf("read agent token row: %v", err)
	}
	if tokenHash != security.HashToken(created.Token) || tokenScope != "agent" || tokenOwner != "org" {
		t.Fatalf("stored token scope or hash mismatch")
	}
	registration := AgentRegistration{
		Hostname: "edge.example.test", OS: "linux", Arch: "amd64", Version: "1.0.0",
		IntervalSeconds: 60, Tags: []string{"production"},
	}
	registered, err := svc.RegisterOrgAgent(ctx, orgID, created.Agent.TokenID, registration, "203.0.113.8:4321")
	if err != nil || registered.ID != created.Agent.ID || registered.Status != "online" || registered.Hostname != registration.Hostname {
		t.Fatalf("RegisterOrgAgent = %#v, error = %v", registered, err)
	}
	if _, err := svc.RegisterOrgAgent(ctx, orgID, created.Agent.TokenID, registration, "203.0.113.8:4321"); !errors.Is(err, ErrAgentConflict) {
		t.Fatalf("second registration error = %v, want ErrAgentConflict", err)
	}
	heartbeat, err := svc.HeartbeatOrgAgent(ctx, orgID, created.Agent.TokenID, AgentHeartbeat{
		UptimeSeconds: 15, IntervalSeconds: 45, Version: "1.0.1", UpdateAvailable: "1.1.0", UpdateRequired: "1.2.0", PolicyState: "key_unknown", NetworkAddresses: []string{"192.168.2.20", "2001:db8::20"},
	}, "203.0.113.9:4321")
	if err != nil || heartbeat.UptimeSeconds != 15 || heartbeat.IntervalSeconds != 45 || heartbeat.Version != "1.0.1" || heartbeat.UpdateAvailable != "1.1.0" || heartbeat.UpdateRequired != "1.2.0" || heartbeat.PolicyState != "key_unknown" || heartbeat.Health != "warn" || !slices.Equal(heartbeat.NetworkAddresses, []string{"192.168.2.20", "2001:db8::20"}) {
		t.Fatalf("HeartbeatOrgAgent = %#v, error = %v", heartbeat, err)
	}
	cpu := 12.5
	sample := AgentMetric{RecordedAt: time.Now().UTC().Truncate(time.Second), CPUPercent: &cpu, CustomMetrics: map[string]any{"queries": 7}}
	samples := make([]AgentMetric, 101)
	for i := range samples {
		samples[i] = sample
	}
	if err := svc.ReportOrgAgent(ctx, orgID, created.Agent.TokenID, samples, "203.0.113.10:4321"); err != nil {
		t.Fatalf("ReportOrgAgent: %v", err)
	}
	var sampleCount int
	if err := database.QueryRowContext(ctx, serverDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&sampleCount)
	}, `SELECT COUNT(*) FROM agent_metrics WHERE agent_id = ?`, created.Agent.ID); err != nil || sampleCount != len(samples) {
		t.Fatalf("reported sample count = %d, want %d, error = %v", sampleCount, len(samples), err)
	}
	metrics, err := svc.OrgAgentMetrics(ctx, orgID, created.Agent.ID, 10)
	if err != nil || len(metrics) != 10 || metrics[0].CustomMetrics["queries"] != float64(7) {
		t.Fatalf("OrgAgentMetrics = %#v, error = %v", metrics, err)
	}
	if _, err := svc.OrgAgentMetrics(ctx, orgID+100, created.Agent.ID, 10); !errors.Is(err, ErrAgentNotFound) {
		t.Fatalf("cross-org metrics error = %v, want ErrAgentNotFound", err)
	}
	if _, err := svc.HeartbeatOrgAgent(ctx, orgID+100, created.Agent.TokenID, AgentHeartbeat{IntervalSeconds: 60}, ""); !errors.Is(err, ErrAgentNotFound) {
		t.Fatalf("cross-org heartbeat error = %v, want ErrAgentNotFound", err)
	}
	items, err := svc.ListOrgAgents(ctx, orgID)
	if err != nil || len(items) != 1 || items[0].ZoneScope != "selected" || len(items[0].ZoneIDs) != 1 || items[0].ZoneIDs[0] != zoneID {
		t.Fatalf("ListOrgAgents = %#v, error = %v", items, err)
	}
	page, total, err := svc.ListOrgAgentsPage(ctx, orgID, 1, 0)
	if err != nil || len(page) != 1 || total != 1 || page[0].ID != created.Agent.ID {
		t.Fatalf("ListOrgAgentsPage first page = %#v, total = %d, error = %v", page, total, err)
	}
	page, total, err = svc.ListOrgAgentsPage(ctx, orgID, 1, 1)
	if err != nil || len(page) != 0 || total != 1 {
		t.Fatalf("ListOrgAgentsPage empty page = %#v, total = %d, error = %v", page, total, err)
	}
	updated, err := svc.UpdateOrgAgent(ctx, orgID, ownerID, created.Agent.ID, OrgAgentPatch{Name: stringPointer("edge-dns-2"), ZoneScope: stringPointer("all"), ZoneIDs: &[]int64{}})
	if err != nil || updated.Name != "edge-dns-2" || updated.ZoneScope != "all" || len(updated.ZoneIDs) != 0 {
		t.Fatalf("UpdateOrgAgent = %#v, error = %v", updated, err)
	}
	if _, err := svc.OrgAgentByID(ctx, orgID+100, created.Agent.ID); !errors.Is(err, ErrAgentNotFound) {
		t.Fatalf("cross-org lookup error = %v, want ErrAgentNotFound", err)
	}
	rotated, err := svc.RegenerateOrgAgentToken(ctx, orgID, created.Agent.ID)
	if err != nil || rotated.ID == created.Agent.TokenID || len(rotated.Secret) < 5 || rotated.Secret[:4] != "org_" {
		t.Fatalf("RegenerateOrgAgentToken = %#v, error = %v", rotated, err)
	}
	if _, err := svc.HeartbeatOrgAgent(ctx, orgID, created.Agent.TokenID, AgentHeartbeat{IntervalSeconds: 60}, ""); !errors.Is(err, ErrAgentNotFound) {
		t.Fatalf("old token heartbeat error = %v, want ErrAgentNotFound", err)
	}
	if _, err := svc.OrgAgentByToken(ctx, orgID, rotated.ID); err != nil {
		t.Fatalf("replacement token was not bound to its agent: %v", err)
	}
	if err := svc.RemoveOrgAgent(ctx, orgID, ownerID, created.Agent.ID); err != nil {
		t.Fatalf("RemoveOrgAgent: %v", err)
	}
	var count int
	if err := database.QueryRowContext(ctx, serverDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&count)
	}, `SELECT COUNT(*) FROM agents WHERE id=?`, created.Agent.ID); err != nil || count != 0 {
		t.Fatalf("agent rows after deletion = %d, error = %v", count, err)
	}
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&count)
	}, `SELECT COUNT(*) FROM tokens WHERE agent_id=?`, created.Agent.ID); err != nil || count != 0 {
		t.Fatalf("token rows after deletion = %d, error = %v", count, err)
	}
}

func stringPointer(value string) *string { return &value }
