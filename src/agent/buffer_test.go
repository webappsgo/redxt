package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMetricBufferPersistsAndDropsOldestSamples(t *testing.T) {
	buffer, err := openMetricBuffer(t.TempDir(), 2)
	if err != nil {
		t.Fatalf("openMetricBuffer: %v", err)
	}
	for i := range 3 {
		if err := buffer.add(AgentSample{RecordedAt: time.Date(2026, 1, 1, 0, i, 0, 0, time.UTC)}); err != nil {
			t.Fatalf("add sample: %v", err)
		}
	}
	if len(buffer.samples) != 2 || buffer.samples[0].RecordedAt.Minute() != 1 || buffer.samples[1].RecordedAt.Minute() != 2 {
		t.Fatalf("buffer samples = %+v, want newest two in order", buffer.samples)
	}
	loaded, err := openMetricBuffer(filepath.Dir(filepath.Dir(buffer.path)), 2)
	if err != nil {
		t.Fatalf("reload buffer: %v", err)
	}
	if len(loaded.samples) != 2 || !loaded.samples[0].RecordedAt.Equal(buffer.samples[0].RecordedAt) {
		t.Fatalf("reloaded samples = %+v, want persisted queue", loaded.samples)
	}
	if err := loaded.remove(1); err != nil {
		t.Fatalf("remove sent sample: %v", err)
	}
	if len(loaded.samples) != 1 || loaded.samples[0].RecordedAt.Minute() != 2 {
		t.Fatalf("after remove = %+v, want newest sample", loaded.samples)
	}
	info, err := os.Stat(buffer.path)
	if err != nil {
		t.Fatalf("stat buffer file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("buffer file mode = %o, want 600", info.Mode().Perm())
	}
}
