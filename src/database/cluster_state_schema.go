package database

import (
	"context"
	"database/sql"
)

func ensureClusterStateSchema(ctx context.Context, db *DB) error {
	if db == nil || db.Driver() != DriverPostgres {
		return nil
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS srv_cluster_state (
			key        TEXT NOT NULL,
			node_id    TEXT NOT NULL DEFAULT '',
			value      TEXT NOT NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (key, node_id)
		)`)
		return err
	})
}
