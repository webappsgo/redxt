package main

import (
	"context"
	"testing"
	"time"
)

func TestCollectAgentSampleReturnsHostMetrics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sample, err := collectAgentSample(ctx)
	if err != nil {
		t.Fatalf("collectAgentSample: %v", err)
	}
	if sample.RecordedAt.IsZero() || sample.RecordedAt.Location() != time.UTC {
		t.Errorf("RecordedAt = %v, want non-zero UTC time", sample.RecordedAt)
	}
	if sample.MemoryPercent == nil && sample.DiskPercent == nil && sample.CPUPercent == nil {
		t.Fatalf("sample has no core host metric: %+v", sample)
	}
	if sample.MemoryUsedBytes != nil && sample.MemoryTotalBytes != nil && *sample.MemoryUsedBytes > *sample.MemoryTotalBytes {
		t.Errorf("memory used %d exceeds total %d", *sample.MemoryUsedBytes, *sample.MemoryTotalBytes)
	}
}
