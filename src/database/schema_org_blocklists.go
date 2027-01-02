package database

import "context"

// EnsureOrgBlocklistsSchema creates the organization-owned feed registry in
// users.db. The feed body is managed by the DNS filtering subsystem; this
// table keeps its tenant ownership and public status metadata together.
var orgBlocklistTables = []string{
	`CREATE TABLE IF NOT EXISTS org_blocklists (
			id            INTEGER PRIMARY KEY,
			org_id        INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
			url           TEXT NOT NULL,
			type          TEXT NOT NULL,
			format        TEXT NOT NULL,
			policy_scope  TEXT NOT NULL DEFAULT '{}',
			enabled       INTEGER NOT NULL DEFAULT 1,
			entry_count   INTEGER NOT NULL DEFAULT 0,
			last_status   TEXT NOT NULL DEFAULT '',
			last_good_at  TIMESTAMP,
			updated_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
	`CREATE INDEX IF NOT EXISTS idx_org_blocklists_org ON org_blocklists(org_id, id)`,
}

func EnsureOrgBlocklistsSchema(ctx context.Context, db *DB) error {
	return ensureSchema(ctx, db, "organization blocklists", orgBlocklistTables)
}
