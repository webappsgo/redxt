package dns

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

func TestDatabaseSourceLoadsZoneAndRequestedHistoryTogether(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenUsers(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.EnsureUsersSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users (username, email, password_hash) VALUES ('xfr', 'xfr@example.test', 'test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO organizations (slug, name, owner_id) VALUES ('xfr', 'XFR', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO zones
		(org_id, name, kind, serial, soa_mname, soa_rname, status, verified_at)
		VALUES (1, 'example.test.', 'primary', 2026112401, 'ns1.example.test.', 'hostmaster.example.test.', 'active', CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO records (zone_id, name, type, class, ttl, rdata)
		VALUES (1, 'www', 'A', 'IN', 120, '192.0.2.40')`); err != nil {
		t.Fatal(err)
	}
	const oldVersion = `$ORIGIN example.test.
$TTL 3600
example.test. 3600 IN SOA ns1.example.test. hostmaster.example.test. 2026112400 86400 7200 3600000 3600
old 120 IN A 192.0.2.39
`
	if _, err := db.ExecContext(ctx, `INSERT INTO zone_versions (zone_id, serial, content) VALUES (1, 2026112400, ?)`, oldVersion); err != nil {
		t.Fatal(err)
	}
	source := databaseSource{db: db}
	zone, records, history, historyFound, err := source.ZoneTransferSnapshot(ctx, 1, 2026112400, true)
	if err != nil {
		t.Fatal(err)
	}
	if zone.ID != 1 || zone.Serial != 2026112401 || zone.Kind != "primary" {
		t.Fatalf("transfer zone = %#v, want active primary serial 2026112401", zone)
	}
	if len(records) != 1 || records[0].Name != "www" || records[0].RData != "192.0.2.40" {
		t.Fatalf("current records = %#v, want the current www address", records)
	}
	if !historyFound || history != oldVersion {
		t.Fatalf("matching history found = %t, content = %q", historyFound, history)
	}
	_, _, _, historyFound, err = source.ZoneTransferSnapshot(ctx, 1, 2026112399, true)
	if err != nil {
		t.Fatal(err)
	}
	if historyFound {
		t.Fatal("missing historical serial was reported as available")
	}
}

func TestDatabaseSourceDoesNotServeUntransferredOrExpiredSecondary(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenUsers(config.Database{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := database.EnsureUsersSchema(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users (username, email, password_hash) VALUES ('xfr', 'xfr@example.test', 'test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO organizations (slug, name, owner_id) VALUES ('xfr', 'XFR', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO zones (org_id, name, kind, serial, status, verified_at, expire)
		VALUES (1, 'secondary.example.test.', 'secondary', 10, 'active', CURRENT_TIMESTAMP, 60)`); err != nil {
		t.Fatal(err)
	}
	source := databaseSource{db: db}
	if _, found, err := source.AuthoritativeZone(ctx, "www.secondary.example.test."); err != nil || found {
		t.Fatalf("untransferred secondary found=%t err=%v", found, err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO zone_transfer_state (zone_id, last_success_at) VALUES (1, ?)`, database.FormatTime(time.Now().UTC())); err != nil {
		t.Fatal(err)
	}
	if _, found, err := source.AuthoritativeZone(ctx, "www.secondary.example.test."); err != nil || !found {
		t.Fatalf("fresh secondary found=%t err=%v", found, err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE zone_transfer_state SET last_success_at = ? WHERE zone_id = 1`, database.FormatTime(time.Now().UTC().Add(-2*time.Minute))); err != nil {
		t.Fatal(err)
	}
	if _, found, err := source.AuthoritativeZone(ctx, "www.secondary.example.test."); err != nil || found {
		t.Fatalf("expired secondary found=%t err=%v", found, err)
	}
}
