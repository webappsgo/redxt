package database

import "context"

// EnsureOrgPoliciesSchema creates the org-owned DNS policy registry.
var orgPoliciesTables = []string{
	`CREATE TABLE IF NOT EXISTS org_dns_policies (
			id INTEGER PRIMARY KEY,
			org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			rules TEXT NOT NULL DEFAULT '[]',
			scope TEXT NOT NULL DEFAULT '{}',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(org_id, name)
		)`,
	`CREATE INDEX IF NOT EXISTS idx_org_dns_policies_org ON org_dns_policies(org_id, id)`,
}

func EnsureOrgPoliciesSchema(ctx context.Context, db *DB) error {
	return ensureSchema(ctx, db, "organization DNS policies", orgPoliciesTables)
}
