package admin

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func TestUserAgentLifecycleIsScopedToPersonalOrganization(t *testing.T) {
	svc, serverDB := newTestService(t)
	ctx := context.Background()
	var userID, personalOrgID, otherOrgID, zoneID, foreignZoneID int64
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&userID)
	}, `INSERT INTO users (username,email,password_hash) VALUES ('user-agent-owner','user-agent@example.test','test') RETURNING id`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	for _, org := range []struct {
		slug     string
		personal bool
		dest     *int64
	}{
		{slug: "user-agent-personal", personal: true, dest: &personalOrgID},
		{slug: "user-agent-other", dest: &otherOrgID},
	} {
		if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
			return row.Scan(org.dest)
		}, `INSERT INTO organizations (slug,name,owner_id,personal) VALUES (?, ?, ?, ?) RETURNING id`, org.slug, org.slug, userID, org.personal); err != nil {
			t.Fatalf("insert organization %s: %v", org.slug, err)
		}
	}
	for _, item := range []struct {
		orgID int64
		name  string
		dest  *int64
	}{
		{orgID: personalOrgID, name: "user-zone.test", dest: &zoneID},
		{orgID: otherOrgID, name: "foreign-zone.test", dest: &foreignZoneID},
	} {
		if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
			return row.Scan(item.dest)
		}, `INSERT INTO zones (org_id,name) VALUES (?,?) RETURNING id`, item.orgID, item.name); err != nil {
			t.Fatalf("insert zone %s: %v", item.name, err)
		}
	}
	if _, err := svc.CreateUserAgent(ctx, userID, OrgAgentInput{ZoneScope: "selected", ZoneIDs: []int64{foreignZoneID}}); !errors.Is(err, ErrAgentInvalid) {
		t.Fatalf("foreign zone assignment error = %v, want ErrAgentInvalid", err)
	}
	created, err := svc.CreateUserAgent(ctx, userID, OrgAgentInput{
		Tags: []string{"edge"}, ZoneScope: "selected", ZoneIDs: []int64{zoneID}, RegistrationWindow: "1h",
	})
	if err != nil {
		t.Fatalf("CreateUserAgent: %v", err)
	}
	if created.Agent.ID == "" || created.Agent.Status != "pending" || created.Token[:4] != security.PrefixUser {
		t.Fatalf("created user agent = %#v", created)
	}
	var ownerType, tokenPrefix, tokenScope, tokenHash, agentScope, agentOwner string
	var tokenOwner int64
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&ownerType, &tokenOwner, &tokenPrefix, &tokenScope, &tokenHash)
	}, `SELECT owner_type, owner_id, token_prefix, scope, token_hash FROM tokens WHERE id=?`, created.Agent.TokenID); err != nil {
		t.Fatalf("read enrollment token: %v", err)
	}
	if ownerType != "user" || tokenOwner != userID || tokenPrefix != security.TokenPrefixDisplay(created.Token) || tokenScope != "agent" || tokenHash != security.HashToken(created.Token) {
		t.Fatalf("user agent credential metadata mismatch")
	}
	if err := database.QueryRowContext(ctx, serverDB, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&agentScope, &agentOwner)
	}, `SELECT scope,owner_id FROM agents WHERE id=?`, created.Agent.ID); err != nil {
		t.Fatalf("read user agent: %v", err)
	}
	if agentScope != "user" || agentOwner != strconv.FormatInt(userID, 10) {
		t.Fatalf("agent owner scope = %q/%q, want user/%d", agentScope, agentOwner, userID)
	}
	registration := AgentRegistration{Hostname: "edge.example.test", DisplayName: "edge-dns", OS: "linux", Arch: "amd64", Version: "1.0.0", IntervalSeconds: 60, Tags: []string{"edge"}}
	registered, err := svc.RegisterUserAgent(ctx, userID, created.Agent.TokenID, registration, "203.0.113.8:4321")
	if err != nil || registered.ID != created.Agent.ID || registered.Name != "edge-dns" || registered.Status != "online" {
		t.Fatalf("RegisterUserAgent = %#v, error = %v", registered, err)
	}
	if _, err := svc.RegisterUserAgent(ctx, userID, created.Agent.TokenID, registration, "203.0.113.8:4321"); !errors.Is(err, ErrAgentConflict) {
		t.Fatalf("second registration error = %v, want ErrAgentConflict", err)
	}
	heartbeat, err := svc.HeartbeatUserAgent(ctx, userID, created.Agent.TokenID, AgentHeartbeat{UptimeSeconds: 15, IntervalSeconds: 45, Version: "1.0.1", PolicyState: "key_unknown", NetworkAddresses: []string{"192.168.2.30"}}, "203.0.113.9:4321")
	if err != nil || heartbeat.UptimeSeconds != 15 || heartbeat.IntervalSeconds != 45 || heartbeat.Version != "1.0.1" || heartbeat.PolicyState != "key_unknown" || heartbeat.Health != "warn" || !slices.Equal(heartbeat.NetworkAddresses, []string{"192.168.2.30"}) {
		t.Fatalf("HeartbeatUserAgent = %#v, error = %v", heartbeat, err)
	}
	cpu := 12.5
	sample := AgentMetric{RecordedAt: time.Now().UTC().Truncate(time.Second), CPUPercent: &cpu, CustomMetrics: map[string]any{"queries": 7}}
	if err := svc.ReportUserAgent(ctx, userID, created.Agent.TokenID, []AgentMetric{sample}, "203.0.113.10:4321"); err != nil {
		t.Fatalf("ReportUserAgent: %v", err)
	}
	metrics, err := svc.UserAgentMetrics(ctx, userID, created.Agent.ID, 10)
	if err != nil || len(metrics) != 1 || metrics[0].CustomMetrics["queries"] != float64(7) {
		t.Fatalf("UserAgentMetrics = %#v, error = %v", metrics, err)
	}
	if _, err := svc.UserAgentByID(ctx, userID+1, created.Agent.ID); !errors.Is(err, ErrAgentNotFound) {
		t.Fatalf("cross-user lookup error = %v, want ErrAgentNotFound", err)
	}
	items, err := svc.ListUserAgents(ctx, userID)
	if err != nil || len(items) != 1 || items[0].ZoneIDs[0] != zoneID {
		t.Fatalf("ListUserAgents = %#v, error = %v", items, err)
	}
	page, total, err := svc.ListUserAgentsPage(ctx, userID, 1, 0)
	if err != nil || len(page) != 1 || total != 1 || page[0].ID != created.Agent.ID {
		t.Fatalf("ListUserAgentsPage first page = %#v, total = %d, error = %v", page, total, err)
	}
	page, total, err = svc.ListUserAgentsPage(ctx, userID, 1, 1)
	if err != nil || len(page) != 0 || total != 1 {
		t.Fatalf("ListUserAgentsPage empty page = %#v, total = %d, error = %v", page, total, err)
	}
	updated, err := svc.UpdateUserAgent(ctx, userID, created.Agent.ID, OrgAgentPatch{Name: stringPointer("edge-dns-2"), ZoneScope: stringPointer("all"), ZoneIDs: &[]int64{}})
	if err != nil || updated.Name != "edge-dns-2" || updated.ZoneScope != "all" || len(updated.ZoneIDs) != 0 {
		t.Fatalf("UpdateUserAgent = %#v, error = %v", updated, err)
	}
	rotated, err := svc.RegenerateUserAgentToken(ctx, userID, created.Agent.ID)
	if err != nil || rotated.ID == created.Agent.TokenID || rotated.Secret[:4] != security.PrefixUser {
		t.Fatalf("RegenerateUserAgentToken = %#v, error = %v", rotated, err)
	}
	if _, err := svc.HeartbeatUserAgent(ctx, userID, created.Agent.TokenID, AgentHeartbeat{IntervalSeconds: 60}, ""); !errors.Is(err, ErrAgentNotFound) {
		t.Fatalf("old user token heartbeat error = %v, want ErrAgentNotFound", err)
	}
	if _, err := svc.UserAgentByToken(ctx, userID, rotated.ID); err != nil {
		t.Fatalf("replacement token not bound to user agent: %v", err)
	}
	if instructions, err := svc.UserAgentInstructions(ctx, userID, rotated.ID, 0, ""); err != nil || len(instructions) != 0 {
		t.Fatalf("UserAgentInstructions = %q, error = %v", instructions, err)
	}
	if err := svc.RemoveUserAgent(ctx, userID, created.Agent.ID); err != nil {
		t.Fatalf("RemoveUserAgent: %v", err)
	}
	var count int
	if err := database.QueryRowContext(ctx, serverDB, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&count) }, `SELECT COUNT(*) FROM agents WHERE id=?`, created.Agent.ID); err != nil || count != 0 {
		t.Fatalf("agent rows after removal = %d, error = %v", count, err)
	}
	if err := database.QueryRowContext(ctx, serverDB, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&count) }, `SELECT COUNT(*) FROM agent_metrics WHERE agent_id=?`, created.Agent.ID); err != nil || count != 0 {
		t.Fatalf("agent metric rows after removal = %d, error = %v", count, err)
	}
	if err := database.QueryRowContext(ctx, svc.store.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&count) }, `SELECT COUNT(*) FROM tokens WHERE agent_id=?`, created.Agent.ID); err != nil || count != 0 {
		t.Fatalf("agent token rows after removal = %d, error = %v", count, err)
	}
}
