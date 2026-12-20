package startup

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

func TestAllowSensitiveAttemptPersistsActorLimitsAcrossReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		allowed, err := allowSensitiveAttempt(ctx, db, "uid:1000", "pgp", 5, now.Add(time.Duration(i)*time.Minute))
		if err != nil || !allowed {
			t.Fatalf("attempt %d: allowed=%v err=%v", i+1, allowed, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = database.OpenServer(config.Database{Type: database.DriverSQLite}, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	allowed, err := allowSensitiveAttempt(ctx, db, "uid:1000", "pgp", 5, now.Add(10*time.Minute))
	if err != nil || allowed {
		t.Fatalf("sixth attempt after reopen: allowed=%v err=%v, want denied", allowed, err)
	}
	allowed, err = allowSensitiveAttempt(ctx, db, "uid:2000", "pgp", 5, now.Add(10*time.Minute))
	if err != nil || !allowed {
		t.Fatalf("different actor: allowed=%v err=%v, want allowed", allowed, err)
	}
	allowed, err = allowSensitiveAttempt(ctx, db, "uid:1000", "pgp", 5, now.Add(61*time.Minute))
	if err != nil || !allowed {
		t.Fatalf("after window: allowed=%v err=%v, want allowed", allowed, err)
	}
}

func TestAllowSensitiveAttemptPrivateExportLimit(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := database.EnsureServerSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	allowed, err := allowSensitiveAttempt(ctx, db, "uid:1000", "pgp_export", 1, now)
	if err != nil || !allowed {
		t.Fatalf("first private export: allowed=%v err=%v", allowed, err)
	}
	allowed, err = allowSensitiveAttempt(ctx, db, "uid:1000", "pgp_export", 1, now.Add(time.Minute))
	if err != nil || allowed {
		t.Fatalf("second private export: allowed=%v err=%v, want denied", allowed, err)
	}
}
