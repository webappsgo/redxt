package database

import (
	"context"
	"testing"
)

func TestEnsureOrgDHCPSchemaIsIdempotent(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `CREATE TABLE organizations (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatalf("create organizations fixture: %v", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := EnsureOrgDHCPSchema(ctx, db); err != nil {
			t.Fatalf("EnsureOrgDHCPSchema attempt %d: %v", attempt+1, err)
		}
	}
	var serverAssignmentsColumn int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('org_dhcp_scopes') WHERE name = 'server_assignments'`).Scan(&serverAssignmentsColumn); err != nil {
		t.Fatalf("read current server_assignments column: %v", err)
	}
	if serverAssignmentsColumn != 1 {
		t.Fatalf("server_assignments column count = %d, want 1", serverAssignmentsColumn)
	}
	for _, name := range []string{"org_dhcp_scopes", "org_dhcp_reservations", "org_dhcp_leases"} {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&count); err != nil {
			t.Fatalf("read %s schema: %v", name, err)
		}
		if count != 1 {
			t.Errorf("table %s count = %d, want 1", name, count)
		}
	}
}

func TestPostgresInsertIDsIncludeOrgDHCP(t *testing.T) {
	for _, table := range []string{"org_dhcp_scopes", "org_dhcp_reservations", "org_dhcp_leases"} {
		if !postgresInsertNeedsID("INSERT INTO " + table + " (org_id) VALUES (?)") {
			t.Errorf("PostgreSQL insert into %s does not request its generated ID", table)
		}
	}
}
