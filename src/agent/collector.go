package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gopsutilnet "github.com/shirou/gopsutil/v4/net"
)

type AgentSample struct {
	RecordedAt       time.Time      `json:"recorded_at"`
	CPUPercent       *float64       `json:"cpu_percent,omitempty"`
	MemoryPercent    *float64       `json:"memory_percent,omitempty"`
	MemoryUsedBytes  *int64         `json:"memory_used_bytes,omitempty"`
	MemoryTotalBytes *int64         `json:"memory_total_bytes,omitempty"`
	DiskPercent      *float64       `json:"disk_percent,omitempty"`
	DiskUsedBytes    *int64         `json:"disk_used_bytes,omitempty"`
	DiskTotalBytes   *int64         `json:"disk_total_bytes,omitempty"`
	NetworkRXBytes   *int64         `json:"network_rx_bytes,omitempty"`
	NetworkTXBytes   *int64         `json:"network_tx_bytes,omitempty"`
	Load1            *float64       `json:"load_1,omitempty"`
	Load5            *float64       `json:"load_5,omitempty"`
	Load15           *float64       `json:"load_15,omitempty"`
	CustomMetrics    map[string]any `json:"custom_metrics,omitempty"`
}

// collectAgentSample collects host metrics when the operating system exposes
// them. Unsupported optional metrics remain omitted rather than being reported
// as zero.
func collectAgentSample(ctx context.Context) (AgentSample, error) {
	sample := AgentSample{RecordedAt: time.Now().UTC().Truncate(time.Second)}
	if values, err := cpu.PercentWithContext(ctx, 200*time.Millisecond, false); err == nil && len(values) > 0 {
		sample.CPUPercent = floatMetric(values[0])
	}
	if value, err := mem.VirtualMemoryWithContext(ctx); err == nil && value != nil {
		sample.MemoryPercent = floatMetric(value.UsedPercent)
		sample.MemoryUsedBytes = intMetric(value.Used)
		sample.MemoryTotalBytes = intMetric(value.Total)
	}
	if value, err := disk.UsageWithContext(ctx, systemDiskPath()); err == nil && value != nil {
		sample.DiskPercent = floatMetric(value.UsedPercent)
		sample.DiskUsedBytes = intMetric(value.Used)
		sample.DiskTotalBytes = intMetric(value.Total)
	}
	if values, err := gopsutilnet.IOCountersWithContext(ctx, false); err == nil && len(values) > 0 {
		sample.NetworkRXBytes = intMetric(values[0].BytesRecv)
		sample.NetworkTXBytes = intMetric(values[0].BytesSent)
	}
	if value, err := load.AvgWithContext(ctx); err == nil && value != nil {
		sample.Load1 = floatMetric(value.Load1)
		sample.Load5 = floatMetric(value.Load5)
		sample.Load15 = floatMetric(value.Load15)
	}
	if sample.MemoryPercent == nil && sample.DiskPercent == nil && sample.CPUPercent == nil {
		return AgentSample{}, fmt.Errorf("host metrics are unavailable on %s", runtime.GOOS)
	}
	return sample, nil
}

func systemDiskPath() string {
	if runtime.GOOS != "windows" {
		return string(filepath.Separator)
	}
	path, err := os.Executable()
	if err != nil {
		return "."
	}
	if volume := filepath.VolumeName(path); volume != "" {
		return volume + string(filepath.Separator)
	}
	return "."
}

func floatMetric(value float64) *float64 { return &value }
func intMetric(value uint64) *int64 {
	if value > uint64(^uint64(0)>>1) {
		return nil
	}
	converted := int64(value)
	return &converted
}
