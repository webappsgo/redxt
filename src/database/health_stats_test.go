package database

import (
	"context"
	"testing"
	"time"
)

func TestHealthRequestStatsPersistAndUseTwentyFourHourlyBuckets(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	now := time.Date(2026, time.December, 3, 12, 45, 0, 0, time.FixedZone("local", -5*60*60))
	currentHour := healthRequestHour(now).Unix()
	oldHour := healthRequestHour(now).Add(-24 * time.Hour).Unix()
	buckets := []HealthRequestBucket{
		{Hour: currentHour, Requests: 2},
		{Hour: currentHour - int64(time.Hour/time.Second), Requests: 1},
		{Hour: oldHour, Requests: 4},
	}
	if err := FlushHealthRequestStats(ctx, db, 7, buckets, now); err != nil {
		t.Fatalf("FlushHealthRequestStats: %v", err)
	}
	stats, err := ReadHealthRequestStats(ctx, db, now)
	if err != nil {
		t.Fatalf("ReadHealthRequestStats: %v", err)
	}
	if stats.Total != 7 || stats.Requests24 != 3 {
		t.Fatalf("stats = %+v, want total 7 and rolling 3", stats)
	}

	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("repeat EnsureServerSchema: %v", err)
	}
	if err := FlushHealthRequestStats(ctx, db, 2, []HealthRequestBucket{{Hour: currentHour, Requests: 2}}, now); err != nil {
		t.Fatalf("second FlushHealthRequestStats: %v", err)
	}
	stats, err = ReadHealthRequestStats(ctx, db, now)
	if err != nil {
		t.Fatalf("ReadHealthRequestStats after second flush: %v", err)
	}
	if stats.Total != 9 || stats.Requests24 != 5 {
		t.Fatalf("persisted stats = %+v, want total 9 and rolling 5", stats)
	}
}

func TestFlushHealthRequestStatsRejectsInvalidBuckets(t *testing.T) {
	db := openTestDB(t)
	if err := EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	err := FlushHealthRequestStats(context.Background(), db, 1, []HealthRequestBucket{{Hour: 123, Requests: 1}}, time.Now())
	if err == nil {
		t.Fatal("FlushHealthRequestStats accepted a non-hour bucket")
	}
}
