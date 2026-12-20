package database

// serverPXETables stores instance-wide boot media and its append-only audit
// history. Organization-owned boot profiles live in users.db.
var serverPXETables = []string{
	`CREATE TABLE IF NOT EXISTS boot_assets (
		id                  INTEGER PRIMARY KEY,
		name                TEXT NOT NULL,
		original_filename   TEXT NOT NULL DEFAULT '',
		storage_key         TEXT NOT NULL UNIQUE,
		size_bytes          INTEGER NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
		sha256              TEXT NOT NULL DEFAULT '',
		source_kind         TEXT NOT NULL DEFAULT 'upload' CHECK (source_kind IN ('upload', 'import')),
		source_host         TEXT NOT NULL DEFAULT '',
		state               TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'published', 'revoked', 'error')),
		verification_status TEXT NOT NULL DEFAULT 'pending' CHECK (verification_status IN ('pending', 'verified', 'failed', 'unchecked')),
		created_by          TEXT NOT NULL DEFAULT '',
		created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_boot_assets_state_created ON boot_assets(state, created_at DESC)`,
	`CREATE TABLE IF NOT EXISTS boot_asset_audit (
		id          INTEGER PRIMARY KEY,
		asset_id    INTEGER,
		asset_name  TEXT NOT NULL DEFAULT '',
		action      TEXT NOT NULL,
		actor_type  TEXT NOT NULL DEFAULT 'system' CHECK (actor_type IN ('admin', 'operator', 'system')),
		actor_id    TEXT NOT NULL DEFAULT '',
		details     TEXT NOT NULL DEFAULT '{}',
		created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`,
	`CREATE INDEX IF NOT EXISTS idx_boot_asset_audit_asset_time ON boot_asset_audit(asset_id, created_at DESC)`,
}

// serverPXEUpdates contains add-only changes introduced in daily-422-g3ce0ca61979a.
var serverPXEUpdates = []string{}
