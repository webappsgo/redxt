package startup

import (
	"context"
	"math"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/webappsgo/redxt/src/database"
)

func (s *Server) clusterTelemetry(ctx context.Context) (database.NodeSystemInfo, database.NodeDatabaseInfo, database.NodeTorInfo, time.Time) {
	now := time.Now().UTC()
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	system := database.NodeSystemInfo{}
	if values, err := cpu.PercentWithContext(probeCtx, 200*time.Millisecond, false); err == nil && len(values) > 0 {
		system.CPUPercent = clusterFloatMetric(values[0])
	}
	if memory, err := mem.VirtualMemoryWithContext(probeCtx); err == nil && memory != nil {
		system.MemoryUsedBytes = clusterIntMetric(memory.Used)
		system.MemoryTotalBytes = clusterIntMetric(memory.Total)
	}
	if usage, err := disk.UsageWithContext(probeCtx, s.Paths.Data); err == nil && usage != nil {
		system.DiskUsedBytes = clusterIntMetric(usage.Used)
		system.DiskTotalBytes = clusterIntMetric(usage.Total)
	}

	databaseInfo := database.NodeDatabaseInfo{Status: "unavailable"}
	databaseCtx, databaseCancel := context.WithTimeout(ctx, 750*time.Millisecond)
	started := time.Now()
	if s.ServerDB != nil && s.ServerDB.PingContext(databaseCtx) == nil {
		latency := int64(time.Since(started) / time.Millisecond)
		databaseInfo.Status = "healthy"
		databaseInfo.LatencyMS = &latency
	}
	databaseCancel()

	torInfo := database.NodeTorInfo{Status: "unavailable"}
	tor, _, torState, _ := s.overlaySnapshot()
	switch {
	case torState == "disabled":
		torInfo.Status = "disabled"
	case torState == "running" && tor != nil && tor.OnionAddress() != "":
		address := tor.OnionAddress()
		torInfo.Status = "enabled"
		torInfo.OnionAddress = &address
	}

	return system, databaseInfo, torInfo, now
}

func clusterFloatMetric(value float64) *float64 {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return nil
	}
	return &value
}

func clusterIntMetric(value uint64) *int64 {
	if value > math.MaxInt64 {
		return nil
	}
	converted := int64(value)
	return &converted
}
