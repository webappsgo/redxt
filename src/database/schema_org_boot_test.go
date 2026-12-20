package database

import (
	"context"
	"testing"
)

func TestEnsureOrgBootSchemaIsIdempotent(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := EnsureOrgBootSchema(ctx, db); err != nil {
			t.Fatalf("EnsureOrgBootSchema attempt %d: %v", attempt+1, err)
		}
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'org_boot_profiles'`).Scan(&count); err != nil {
		t.Fatalf("read profile schema: %v", err)
	}
	if count != 1 {
		t.Fatalf("org_boot_profiles count = %d, want 1", count)
	}
}

func TestOrgBootProfileHasGeneratedPostgresIDAndLegacyMapping(t *testing.T) {
	if !postgresInsertNeedsID("INSERT INTO org_boot_profiles (org_id) VALUES (?)") {
		t.Fatal("PostgreSQL insert into org_boot_profiles does not request its generated ID")
	}
	for _, mapping := range legacyPostgresTableMappings() {
		if mapping.source == "org_boot_profiles" && mapping.target == "usr_org_boot_profiles" {
			return
		}
	}
	t.Fatal("legacy org_boot_profiles table mapping is missing")
}
