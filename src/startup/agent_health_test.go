package startup

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/health"
)

func TestAgentHealthRegistryReportsFleetAndPerAgentState(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	server := &Server{ServerDB: db}
	server.registerAgentHealthChecks()
	registry := server.agentHealth
	t.Cleanup(registry.unregister)

	now := time.Now().UTC().Truncate(time.Second)
	for _, agent := range []struct {
		id, status, policyState string
		tokenID                 int
		seen                    time.Time
	}{
		{id: "healthy-agent", status: "online", tokenID: 1, seen: now},
		{id: "offline-agent", status: "offline", tokenID: 2, seen: now.Add(-time.Hour)},
		{id: "pending-agent", status: "pending", tokenID: 3},
		{id: "unknown-key-agent", status: "online", policyState: "key_unknown", tokenID: 4, seen: now},
	} {
		var seen any
		if !agent.seen.IsZero() {
			seen = database.FormatTime(agent.seen)
		}
		if _, err := database.ExecContext(ctx, db, database.TimeoutWrite,
			`INSERT INTO agents (id, name, scope, token_id, status, interval_seconds, last_seen_at, policy_state) VALUES (?, ?, 'admin', ?, ?, 60, ?, ?)`,
			agent.id, agent.id, agent.tokenID, agent.status, seen, agent.policyState); err != nil {
			t.Fatalf("insert %s: %v", agent.id, err)
		}
	}

	if err := registry.refresh(ctx); err != nil {
		t.Fatalf("refresh agent health: %v", err)
	}
	health.RefreshRegistered()
	if got := registry.aggregate(); got != health.CheckDegraded {
		t.Fatalf("aggregate health = %q, want degraded", got)
	}
	if registry.totalCount() != 4 || registry.healthyCount() != 1 {
		t.Fatalf("agent counts = total %d healthy %d, want 4/1", registry.totalCount(), registry.healthyCount())
	}
	checks := make(map[string]string)
	for _, check := range health.RegisteredChecks() {
		checks[check.Key] = check.Value
	}
	if checks["agents"] != health.CheckDegraded || checks[agentHealthCheckKey("healthy-agent")] != health.CheckOK ||
		checks[agentHealthCheckKey("offline-agent")] != health.CheckError || checks[agentHealthCheckKey("pending-agent")] != health.CheckError ||
		checks[agentHealthCheckKey("unknown-key-agent")] != health.CheckDegraded {
		t.Fatalf("agent health checks = %#v", checks)
	}
	stats := make(map[string]int64)
	for _, stat := range health.RegisteredStats() {
		stats[stat.Key] = stat.Value
	}
	if stats["agents_total"] != 4 || stats["agents_healthy"] != 1 {
		t.Fatalf("agent health stats = %#v, want total 4 healthy 1", stats)
	}

	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite, `UPDATE agents SET status = 'offline'`); err != nil {
		t.Fatalf("mark agents offline: %v", err)
	}
	if err := registry.refresh(ctx); err != nil {
		t.Fatalf("refresh offline agent health: %v", err)
	}
	health.RefreshRegistered()
	if got := registry.aggregate(); got != health.CheckError {
		t.Fatalf("all-offline aggregate health = %q, want error", got)
	}

	if _, err := database.ExecContext(ctx, db, database.TimeoutWrite, `DELETE FROM agents`); err != nil {
		t.Fatalf("remove agents: %v", err)
	}
	if err := registry.refresh(ctx); err != nil {
		t.Fatalf("refresh empty agent health: %v", err)
	}
	health.RefreshRegistered()
	if got := registry.aggregate(); got != health.CheckOK || registry.totalCount() != 0 || registry.healthyCount() != 0 {
		t.Fatalf("empty fleet = check %q total %d healthy %d, want ok/0/0", got, registry.totalCount(), registry.healthyCount())
	}
	for _, check := range health.RegisteredChecks() {
		if check.Key == agentHealthCheckKey("healthy-agent") || check.Key == agentHealthCheckKey("offline-agent") || check.Key == agentHealthCheckKey("pending-agent") {
			t.Errorf("deleted agent check %q remains registered", check.Key)
		}
	}
}

func TestAgentHealthRegistryUsesThreeCollectionIntervals(t *testing.T) {
	if got := agentHealthCheckKey("agent-id"); len(got) != len("agent_")+64 {
		t.Fatalf("agent check key length = %d, want hashed opaque identifier", len(got))
	}
	if fresh := agentHealthIsFresh("online", time.Now().UTC().Add(-2*time.Minute), 60, time.Now().UTC()); !fresh {
		t.Fatal("agent within three collection intervals was considered stale")
	}
	if fresh := agentHealthIsFresh("online", time.Now().UTC().Add(-4*time.Minute), 60, time.Now().UTC()); fresh {
		t.Fatal("agent past three collection intervals was considered fresh")
	}
}
