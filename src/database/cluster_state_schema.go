package database

import (
	"context"
)

func ensureClusterStateSchema(ctx context.Context, db *DB) error {
	if db == nil || db.IsSQLite() || (db.Driver() != DriverPostgres && db.Driver() != DriverMySQL && db.Driver() != DriverMSSQL) {
		return nil
	}
	return ensureSchema(ctx, db, "cluster state", []string{`CREATE TABLE IF NOT EXISTS srv_cluster_state (
			key        TEXT NOT NULL,
			node_id    TEXT NOT NULL DEFAULT '',
			value      TEXT NOT NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (key, node_id)
		)`})
}
