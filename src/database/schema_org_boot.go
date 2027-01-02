package database

import "context"

// EnsureOrgBootSchema creates organization-owned profiles. Asset identifiers
// are logical references because the instance catalog lives in server.db.
var orgBootTables = []string{
	`CREATE TABLE IF NOT EXISTS org_boot_profiles (
			id INTEGER PRIMARY KEY,
			org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			asset_id INTEGER NOT NULL,
			architecture TEXT NOT NULL,
			firmware TEXT NOT NULL,
			boot_selection TEXT NOT NULL DEFAULT '{}',
			access_policy TEXT NOT NULL DEFAULT '{}',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(org_id, id),
			UNIQUE(org_id, name, architecture, firmware)
		)`,
	`CREATE INDEX IF NOT EXISTS idx_org_boot_profiles_asset ON org_boot_profiles(asset_id, enabled, id)`,
}

func EnsureOrgBootSchema(ctx context.Context, db *DB) error {
	return ensureSchema(ctx, db, "organization boot profiles", orgBootTables)
}
