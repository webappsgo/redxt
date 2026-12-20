package database

import "context"

// ensureOrgDatasetsSchema creates organization-owned published dataset
// metadata and records in users.db. Global datasets remain in server.db.
func ensureOrgDatasetsSchema(ctx context.Context, db *DB) error {
	return ensureSchema(ctx, db, "organization datasets", orgDatasetTables, nil)
}

var orgDatasetTables = []string{
	`CREATE TABLE IF NOT EXISTS org_data_zones (
		id INTEGER PRIMARY KEY,
		org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
		dataset TEXT NOT NULL,
		name TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		zone TEXT NOT NULL,
		source_url TEXT NOT NULL DEFAULT '',
		source_settings TEXT NOT NULL DEFAULT '{}',
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(org_id, dataset)
	)`,
	`CREATE TABLE IF NOT EXISTS org_dataset_records (
		id INTEGER PRIMARY KEY,
		org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
		dataset_id INTEGER NOT NULL REFERENCES org_data_zones(id) ON DELETE CASCADE,
		key TEXT NOT NULL,
		value TEXT NOT NULL,
		metadata TEXT NOT NULL DEFAULT '{}',
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(dataset_id, key)
	)`,
	`CREATE INDEX IF NOT EXISTS org_dataset_records_org_dataset ON org_dataset_records(org_id, dataset_id, key)`,
}
