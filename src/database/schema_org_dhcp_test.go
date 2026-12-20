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
	if _, err := db.ExecContext(ctx, `CREATE TABLE org_dhcp_scopes (
		id INTEGER PRIMARY KEY,
		org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
		family TEXT NOT NULL,
		subnet TEXT NOT NULL,
		pool_start TEXT NOT NULL,
		pool_end TEXT NOT NULL,
		relay TEXT NOT NULL DEFAULT '{}',
		client_options TEXT NOT NULL DEFAULT '{}',
		dns_update_policy TEXT NOT NULL DEFAULT '{}',
		boot_profile_id INTEGER,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(org_id, id)
	)`); err != nil {
		t.Fatalf("create legacy DHCP scope table: %v", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := EnsureOrgDHCPSchema(ctx, db); err != nil {
			t.Fatalf("EnsureOrgDHCPSchema attempt %d: %v", attempt+1, err)
		}
	}
	var serverAssignmentsColumn int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('org_dhcp_scopes') WHERE name = 'server_assignments'`).Scan(&serverAssignmentsColumn); err != nil {
		t.Fatalf("read server_assignments column: %v", err)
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

func TestLegacyPostgresTableMappingsIncludeOrgDHCP(t *testing.T) {
	want := map[string]string{
		"org_dhcp_scopes":       "usr_org_dhcp_scopes",
		"org_dhcp_reservations": "usr_org_dhcp_reservations",
		"org_dhcp_leases":       "usr_org_dhcp_leases",
	}
	got := make(map[string]string)
	for _, mapping := range legacyPostgresTableMappings() {
		got[mapping.source] = mapping.target
	}
	for source, target := range want {
		if got[source] != target {
			t.Errorf("legacy table %q maps to %q, want %q", source, got[source], target)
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
