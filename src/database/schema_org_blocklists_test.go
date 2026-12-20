package database

import (
	"context"
	"testing"
)

func TestEnsureOrgBlocklistsSchemaIsIdempotent(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureUsersSchema(ctx, db); err != nil {
		t.Fatalf("EnsureUsersSchema: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := EnsureOrgBlocklistsSchema(ctx, db); err != nil {
			t.Fatalf("EnsureOrgBlocklistsSchema: %v", err)
		}
	}
	var found int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'org_blocklists'`).Scan(&found); err != nil {
		t.Fatalf("read org_blocklists schema: %v", err)
	}
	if found != 1 {
		t.Fatalf("org_blocklists table count = %d, want 1", found)
	}
	columns := map[string]bool{}
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(org_blocklists)`)
	if err != nil {
		t.Fatalf("read org_blocklists columns: %v", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatalf("scan org_blocklists column: %v", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read org_blocklists columns: %v", err)
	}
	for _, name := range []string{"org_id", "url", "type", "format", "policy_scope", "entry_count", "last_status", "last_good_at"} {
		if !columns[name] {
			t.Errorf("org_blocklists missing %q column", name)
		}
	}
}
