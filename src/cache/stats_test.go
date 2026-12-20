package cache

import (
	"context"
	"math"
	"testing"
)

func TestUsageTracksSuccessfulReadsAndSupportsInternalExclusion(t *testing.T) {
	before := Usage()
	client := newMemoryCache()
	defer func() { _ = client.Close() }()
	ctx := context.Background()

	if _, found, err := client.Get(ctx, "missing"); err != nil || found {
		t.Fatalf("missing Get = (found %t, err %v), want (false, nil)", found, err)
	}
	if err := client.Set(ctx, "present", []byte("value"), 0); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if _, found, err := client.Get(ctx, "present"); err != nil || !found {
		t.Fatalf("present Get = (found %t, err %v), want (true, nil)", found, err)
	}
	internal := WithoutUsageStats(ctx)
	if _, _, err := client.Get(internal, "internal-miss"); err != nil {
		t.Fatalf("internal Get: %v", err)
	}

	after := Usage()
	if after.Hits-before.Hits != 1 || after.Misses-before.Misses != 1 {
		t.Fatalf("usage delta = (%d hits, %d misses), want (1, 1)", after.Hits-before.Hits, after.Misses-before.Misses)
	}
	total := after.Hits + after.Misses
	wantRatio := math.Round((float64(after.Hits)/float64(total))*10000) / 10000
	if got := HitRatio(); got != wantRatio {
		t.Fatalf("HitRatio() = %v, want %v", got, wantRatio)
	}
}
