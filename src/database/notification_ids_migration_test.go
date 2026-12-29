package database

import (
	"context"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/logging"
)

func TestMigrateNotificationPublicIDsPreservesInternalIDs(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	for _, table := range []string{"admin_notifications", "user_notifications"} {
		if _, err := db.ExecContext(ctx, "CREATE TABLE "+table+" (id INTEGER PRIMARY KEY, title TEXT NOT NULL)"); err != nil {
			t.Fatalf("create %s: %v", table, err)
		}
		if _, err := db.ExecContext(ctx, "INSERT INTO "+table+" (id, title) VALUES (7, 'first'), (9, 'second')"); err != nil {
			t.Fatalf("seed %s: %v", table, err)
		}
	}
	if err := migrateNotificationPublicIDs(ctx, db); err != nil {
		t.Fatalf("migrate notification identifiers: %v", err)
	}
	for _, table := range []string{"admin_notifications", "user_notifications"} {
		rows, err := db.QueryContext(ctx, "SELECT id, public_id FROM "+table+" ORDER BY id")
		if err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		count := 0
		for rows.Next() {
			var internalID int64
			var publicID string
			if err := rows.Scan(&internalID, &publicID); err != nil {
				_ = rows.Close()
				t.Fatalf("scan %s: %v", table, err)
			}
			if internalID != []int64{7, 9}[count] {
				t.Errorf("%s internal id = %d at row %d", table, internalID, count)
			}
			if _, err := logging.ParseULIDTime(strings.TrimPrefix(publicID, "notif_")); err != nil || !strings.HasPrefix(publicID, "notif_") {
				t.Errorf("%s public id = %q, error = %v", table, publicID, err)
			}
			count++
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			t.Fatalf("iterate %s: %v", table, err)
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close %s: %v", table, err)
		}
		if count != 2 {
			t.Fatalf("%s rows = %d, want 2", table, count)
		}
	}
	if err := migrateNotificationPublicIDs(ctx, db); err != nil {
		t.Fatalf("repeat notification identifier migration: %v", err)
	}
}

func TestMigrateLegacyTextNotificationIDsToCanonicalULIDs(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	for _, table := range []string{"admin_notifications", "user_notifications"} {
		if _, err := db.ExecContext(ctx, "CREATE TABLE "+table+" (id TEXT PRIMARY KEY, title TEXT NOT NULL)"); err != nil {
			t.Fatalf("create %s: %v", table, err)
		}
		if _, err := db.ExecContext(ctx, "INSERT INTO "+table+" (id, title) VALUES ('notif_legacy-token', 'legacy')"); err != nil {
			t.Fatalf("seed %s: %v", table, err)
		}
	}
	if err := migrateNotificationPublicIDs(ctx, db); err != nil {
		t.Fatalf("migrate notification identifiers: %v", err)
	}
	for _, table := range []string{"admin_notifications", "user_notifications"} {
		var id string
		if err := db.QueryRowContext(ctx, "SELECT id FROM "+table).Scan(&id); err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		if !strings.HasPrefix(id, "notif_") {
			t.Errorf("%s id = %q, want notif_ prefix", table, id)
		}
		if _, err := logging.ParseULIDTime(strings.TrimPrefix(id, "notif_")); err != nil {
			t.Errorf("%s id = %q is not canonical: %v", table, id, err)
		}
	}
}
