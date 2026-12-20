package startup

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestLoadAllowlistEntriesMergesConfiguredAndPersistentEntries(t *testing.T) {
	db, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, t.TempDir())
	if err != nil {
		t.Fatalf("OpenServer: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.EnsureServerSchema(context.Background(), db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	addedAt := time.Date(2026, time.December, 13, 12, 0, 0, 0, time.UTC)
	if _, err := database.ExecContext(context.Background(), db, database.TimeoutWrite,
		`INSERT INTO allowlist_entries (cidr, description, added_by, added_at) VALUES (?, ?, ?, ?)`,
		"203.0.113.0/24", "CI network", "site-manager", database.FormatTime(addedAt)); err != nil {
		t.Fatalf("insert persistent entry: %v", err)
	}
	configured := []config.AllowlistEntry{{CIDR: "192.0.2.0/24", Description: "Office", AddedBy: "config"}}
	entries, err := loadAllowlistEntries(context.Background(), db, configured)
	if err != nil {
		t.Fatalf("loadAllowlistEntries: %v", err)
	}
	if len(entries) != 2 || entries[0].AddedBy != "config" || entries[1].AddedBy != "site-manager" || !entries[1].AddedAt.Equal(addedAt) {
		t.Fatalf("merged entries = %+v", entries)
	}
	lookup, err := middleware.NewAllowlistLookup(entries)
	if err != nil {
		t.Fatalf("NewAllowlistLookup: %v", err)
	}
	if !lookup.Contains("192.0.2.9") || !lookup.Contains("203.0.113.8") || lookup.Contains("198.51.100.1") {
		t.Fatal("merged live matcher returned incorrect allowlist results")
	}
}
