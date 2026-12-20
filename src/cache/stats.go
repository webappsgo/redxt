package cache

import (
	"context"
	"math"
	"sync/atomic"
)

type usageContextKey struct{}

var usageCounters struct {
	hits   atomic.Uint64
	misses atomic.Uint64
}

// UsageStats contains process-lifetime successful cache read counts.
type UsageStats struct {
	Hits   uint64
	Misses uint64
}

// WithoutUsageStats excludes internal cache operations from public usage
// statistics while preserving normal cache behavior.
func WithoutUsageStats(ctx context.Context) context.Context {
	return context.WithValue(ctx, usageContextKey{}, true)
}

// Usage returns successful cache read counts since process start.
func Usage() UsageStats {
	return UsageStats{Hits: usageCounters.hits.Load(), Misses: usageCounters.misses.Load()}
}

// HitRatio returns the process-lifetime successful-read hit ratio rounded to
// four decimal places. No observed reads produce zero.
func HitRatio() float64 {
	usage := Usage()
	total := usage.Hits + usage.Misses
	if total == 0 {
		return 0
	}
	return math.Round((float64(usage.Hits)/float64(total))*10000) / 10000
}

func recordGet(ctx context.Context, hit bool) {
	if ctx != nil && ctx.Value(usageContextKey{}) == true {
		return
	}
	if hit {
		usageCounters.hits.Add(1)
	} else {
		usageCounters.misses.Add(1)
	}
}
