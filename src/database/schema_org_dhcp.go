package database

import "context"

// EnsureOrgDHCPSchema creates organization-owned scopes, reservations, and leases.
func EnsureOrgDHCPSchema(ctx context.Context, db *DB) error {
	return ensureSchema(ctx, db, "organization DHCP", []string{
		`CREATE TABLE IF NOT EXISTS org_dhcp_scopes (
			id INTEGER PRIMARY KEY,
			org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
			family TEXT NOT NULL,
			subnet TEXT NOT NULL,
			pool_start TEXT NOT NULL,
			pool_end TEXT NOT NULL,
			server_assignments TEXT NOT NULL DEFAULT '[]',
			relay TEXT NOT NULL DEFAULT '{}',
			client_options TEXT NOT NULL DEFAULT '{}',
			dns_update_policy TEXT NOT NULL DEFAULT '{}',
			boot_profile_id INTEGER,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(org_id, id)
		)`,
		`CREATE TABLE IF NOT EXISTS org_dhcp_reservations (
			id INTEGER PRIMARY KEY,
			org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
			scope_id INTEGER NOT NULL,
			client_identifier TEXT NOT NULL,
			address TEXT NOT NULL,
			settings TEXT NOT NULL DEFAULT '{}',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(org_id, id),
			UNIQUE(scope_id, client_identifier),
			UNIQUE(scope_id, address),
			FOREIGN KEY(org_id, scope_id) REFERENCES org_dhcp_scopes(org_id, id) ON DELETE RESTRICT
		)`,
		`CREATE TABLE IF NOT EXISTS org_dhcp_leases (
			id INTEGER PRIMARY KEY,
			org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
			scope_id INTEGER NOT NULL,
			reservation_id INTEGER,
			client_identifier TEXT NOT NULL,
			address TEXT NOT NULL,
			hostname TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL DEFAULT 'active',
			starts_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(org_id, id),
			FOREIGN KEY(org_id, scope_id) REFERENCES org_dhcp_scopes(org_id, id) ON DELETE RESTRICT,
			FOREIGN KEY(org_id, reservation_id) REFERENCES org_dhcp_reservations(org_id, id) ON DELETE RESTRICT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_org_dhcp_scopes_org ON org_dhcp_scopes(org_id, enabled, id)`,
		`CREATE INDEX IF NOT EXISTS idx_org_dhcp_reservations_scope ON org_dhcp_reservations(org_id, scope_id, enabled, id)`,
		`CREATE INDEX IF NOT EXISTS idx_org_dhcp_leases_org_expiry ON org_dhcp_leases(org_id, state, expires_at, id)`,
		`CREATE INDEX IF NOT EXISTS idx_org_dhcp_leases_scope ON org_dhcp_leases(org_id, scope_id, id)`,
	}, []string{
		`ALTER TABLE org_dhcp_scopes ADD COLUMN server_assignments TEXT NOT NULL DEFAULT '[]'`,
	})
}
