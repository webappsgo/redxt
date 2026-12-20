package database

import (
	"context"
	"testing"
)

func TestEnsureOrgPoliciesSchemaIsIdempotent(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := EnsureOrgPoliciesSchema(ctx, db); err != nil {
			t.Fatalf("EnsureOrgPoliciesSchema: %v", err)
		}
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'org_dns_policies'`).Scan(&count); err != nil {
		t.Fatalf("read org_dns_policies schema: %v", err)
	}
	if count != 1 {
		t.Fatalf("org_dns_policies table count = %d, want 1", count)
	}
}
