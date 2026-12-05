package database

import (
	"context"
	"testing"
	"time"
)

func TestUpdateCheckStateRoundTripAndReplace(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}

	first := UpdateCheckState{
		Branch: "beta", CurrentVersion: "v1.2.0", LatestVersion: "20261204120000-beta",
		Available: true, CheckedAt: time.Date(2026, 12, 4, 12, 0, 0, 0, time.FixedZone("offset", 3600)),
	}
	if err := SaveUpdateCheckState(ctx, db, first); err != nil {
		t.Fatalf("SaveUpdateCheckState first: %v", err)
	}
	loaded, err := LoadUpdateCheckState(ctx, db)
	if err != nil {
		t.Fatalf("LoadUpdateCheckState: %v", err)
	}
	if loaded == nil || loaded.Branch != first.Branch || loaded.CurrentVersion != first.CurrentVersion || loaded.LatestVersion != first.LatestVersion || !loaded.Available || !loaded.CheckedAt.Equal(first.CheckedAt.UTC()) {
		t.Fatalf("loaded state = %+v, want %+v", loaded, first)
	}

	second := UpdateCheckState{
		Branch: "stable", CurrentVersion: "v1.2.0", LatestVersion: "v1.2.0",
		Available: false, CheckedAt: first.CheckedAt.Add(time.Hour),
	}
	if err := SaveUpdateCheckState(ctx, db, second); err != nil {
		t.Fatalf("SaveUpdateCheckState replace: %v", err)
	}
	loaded, err = LoadUpdateCheckState(ctx, db)
	if err != nil {
		t.Fatalf("LoadUpdateCheckState after replace: %v", err)
	}
	if loaded == nil || loaded.Branch != second.Branch || loaded.LatestVersion != second.LatestVersion || loaded.Available || !loaded.CheckedAt.Equal(second.CheckedAt.UTC()) {
		t.Fatalf("replaced state = %+v, want %+v", loaded, second)
	}
}

func TestLoadUpdateCheckStateWithoutResult(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	if err := EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	state, err := LoadUpdateCheckState(context.Background(), db)
	if err != nil {
		t.Fatalf("LoadUpdateCheckState: %v", err)
	}
	if state != nil {
		t.Fatalf("state = %+v, want nil before first successful check", state)
	}
}
