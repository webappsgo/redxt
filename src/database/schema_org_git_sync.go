package database

import "context"

// EnsureOrgGitSyncSchema creates the organization-owned Git sync settings in
// users.db, beside the organizations and zones that those settings reference.
var orgGitSyncTables = []string{
	`CREATE TABLE IF NOT EXISTS org_git_sync_settings (
			org_id INTEGER PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
			remote_url TEXT NOT NULL DEFAULT '',
			branch TEXT NOT NULL DEFAULT 'main',
			auth_type TEXT NOT NULL DEFAULT 'ssh',
			credential_username TEXT NOT NULL DEFAULT '',
			credential_encrypted TEXT NOT NULL DEFAULT '',
			key_version INTEGER NOT NULL DEFAULT 1,
			push_on_change INTEGER NOT NULL DEFAULT 1,
			enabled INTEGER NOT NULL DEFAULT 0,
			last_push_at TIMESTAMP,
			last_revision TEXT NOT NULL DEFAULT '',
			last_error TEXT NOT NULL DEFAULT '',
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
}

func EnsureOrgGitSyncSchema(ctx context.Context, db *DB) error {
	return ensureSchema(ctx, db, "organization git sync", orgGitSyncTables)
}
