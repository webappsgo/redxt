package database

import (
	"context"
	"testing"
	"time"
)

func TestHeartbeatPersistsNodeMonitoringSnapshot(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	cpuPercent := 14.5
	memoryUsed := int64(1200)
	memoryTotal := int64(2400)
	diskUsed := int64(3000)
	diskTotal := int64(6000)
	latency := int64(12)
	onion := "redxtnode.onion"
	telemetryAt := time.Date(2026, 12, 16, 12, 30, 0, 0, time.UTC)
	node := Node{
		ID: "edge-a", UptimeSeconds: 3600, TelemetryAt: telemetryAt,
		SystemInfo: NodeSystemInfo{
			CPUPercent: &cpuPercent, MemoryUsedBytes: &memoryUsed,
			MemoryTotalBytes: &memoryTotal, DiskUsedBytes: &diskUsed, DiskTotalBytes: &diskTotal,
		},
		DatabaseInfo: NodeDatabaseInfo{Status: "healthy", LatencyMS: &latency},
		TorInfo:      NodeTorInfo{Status: "enabled", OnionAddress: &onion},
	}
	if err := Heartbeat(ctx, db, node); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	nodes, err := ListNodes(ctx, db)
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("ListNodes returned %d rows, want 1", len(nodes))
	}
	got := nodes[0]
	if got.UptimeSeconds != node.UptimeSeconds || !got.TelemetryAt.Equal(telemetryAt) {
		t.Fatalf("uptime/timestamp = %d/%s, want %d/%s", got.UptimeSeconds, got.TelemetryAt, node.UptimeSeconds, telemetryAt)
	}
	if got.SystemInfo.CPUPercent == nil || *got.SystemInfo.CPUPercent != cpuPercent ||
		got.SystemInfo.MemoryUsedBytes == nil || *got.SystemInfo.MemoryUsedBytes != memoryUsed ||
		got.SystemInfo.MemoryTotalBytes == nil || *got.SystemInfo.MemoryTotalBytes != memoryTotal ||
		got.SystemInfo.DiskUsedBytes == nil || *got.SystemInfo.DiskUsedBytes != diskUsed ||
		got.SystemInfo.DiskTotalBytes == nil || *got.SystemInfo.DiskTotalBytes != diskTotal {
		t.Fatalf("system snapshot = %+v", got.SystemInfo)
	}
	if got.DatabaseInfo.Status != "healthy" || got.DatabaseInfo.LatencyMS == nil || *got.DatabaseInfo.LatencyMS != latency {
		t.Fatalf("database snapshot = %+v", got.DatabaseInfo)
	}
	if got.TorInfo.Status != "enabled" || got.TorInfo.OnionAddress == nil || *got.TorInfo.OnionAddress != onion {
		t.Fatalf("Tor snapshot = %+v", got.TorInfo)
	}
	if err := Heartbeat(ctx, db, Node{ID: "invalid", UptimeSeconds: -1}); err == nil {
		t.Fatal("Heartbeat accepted negative uptime")
	}
}
