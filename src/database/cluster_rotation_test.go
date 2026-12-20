package database

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCheckSecretRotationAvailabilityFollowsClusterNodeHealth(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	if err := CheckSecretRotationAvailability(ctx, db); err != nil {
		t.Fatalf("empty cluster health check: %v", err)
	}
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO cluster_nodes (node_id, last_seen, joined_at) VALUES (?, ?, ?)`, "healthy-node", FormatTime(now), FormatTime(now)); err != nil {
		t.Fatalf("insert healthy node: %v", err)
	}
	if err := CheckSecretRotationAvailability(ctx, db); err != nil {
		t.Fatalf("healthy node health check: %v", err)
	}
	if _, err := db.Exec(`UPDATE cluster_nodes SET last_seen = ? WHERE node_id = ?`, FormatTime(now.Add(-HeartbeatTimeout-time.Second)), "healthy-node"); err != nil {
		t.Fatalf("mark node degraded: %v", err)
	}
	if err := CheckSecretRotationAvailability(ctx, db); !errors.Is(err, ErrClusterDegraded) {
		t.Fatalf("degraded node health check = %v, want ErrClusterDegraded", err)
	}
	if _, err := db.Exec(`UPDATE cluster_nodes SET last_seen = ? WHERE node_id = ?`, FormatTime(now.Add(-HeartbeatOffline-time.Second)), "healthy-node"); err != nil {
		t.Fatalf("mark node offline: %v", err)
	}
	if err := CheckSecretRotationAvailability(ctx, db); err != nil {
		t.Fatalf("offline node health check: %v", err)
	}
}

func TestCheckSecretRotationAvailabilityRequiresDatabase(t *testing.T) {
	if err := CheckSecretRotationAvailability(context.Background(), nil); err == nil {
		t.Fatal("nil database was accepted for secret rotation")
	}
}
