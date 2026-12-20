package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const clusterPrimaryStateKey = "cluster.primary_node_id"

// InitializeClusterPrimary records the node that initialized the shared
// cluster, without replacing an existing election result.
func InitializeClusterPrimary(ctx context.Context, db *DB, nodeID string) error {
	if db == nil || nodeID == "" {
		return errors.New("database: invalid initial cluster primary")
	}
	if err := ensureClusterStateSchema(ctx, db); err != nil {
		return fmt.Errorf("database: prepare cluster primary state: %w", err)
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		return initializeClusterPrimaryTx(ctx, tx, nodeID, time.Now().UTC())
	})
}

func initializeClusterPrimaryTx(ctx context.Context, tx *sql.Tx, nodeID string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO srv_cluster_state (key, node_id, value, updated_at)
		VALUES (?, '', ?, ?) ON CONFLICT (key, node_id) DO NOTHING`,
		clusterPrimaryStateKey, nodeID, FormatTime(now)); err != nil {
		return fmt.Errorf("database: initialize cluster primary: %w", err)
	}
	_, err := tx.ExecContext(ctx, `UPDATE srv_cluster_state SET value = ?, updated_at = ?
		WHERE key = ? AND node_id = '' AND value = ''`,
		nodeID, FormatTime(now), clusterPrimaryStateKey)
	return err
}

// ElectClusterPrimary keeps the recorded primary while healthy. If it is no
// longer healthy, all nodes reading the shared heartbeat table choose the
// same lowest-ID healthy successor and persist that choice atomically.
func ElectClusterPrimary(ctx context.Context, db *DB, now time.Time) (Node, bool, error) {
	if db == nil || (db.Driver() != DriverPostgres && !db.IsSQLite()) {
		return Node{}, false, errors.New("database: unsupported cluster primary database")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var selected Node
	found := false
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO srv_cluster_state (key, node_id, value, updated_at)
			VALUES (?, '', '', ?) ON CONFLICT (key, node_id) DO NOTHING`,
			clusterPrimaryStateKey, FormatTime(now)); err != nil {
			return err
		}
		query := `SELECT value FROM srv_cluster_state WHERE key = ? AND node_id = ''`
		if db.Driver() == DriverPostgres {
			query += ` FOR UPDATE`
		}
		var primaryID string
		if err := tx.QueryRowContext(ctx, query, clusterPrimaryStateKey).Scan(&primaryID); err != nil {
			return err
		}
		nodes, err := listNodesTx(ctx, tx)
		if err != nil {
			return err
		}
		selected, found = StickyPrimaryNodeAt(nodes, primaryID, now)
		if !found {
			return nil
		}
		_, err = tx.ExecContext(ctx, `UPDATE srv_cluster_state SET value = ?, updated_at = ?
			WHERE key = ? AND node_id = ''`, selected.ID, FormatTime(now), clusterPrimaryStateKey)
		return err
	})
	if err != nil {
		return Node{}, false, fmt.Errorf("database: elect cluster primary: %w", err)
	}
	return selected, found, nil
}

func listNodesTx(ctx context.Context, tx *sql.Tx) ([]Node, error) {
	rows, err := tx.QueryContext(ctx, `SELECT node_id, display_name, hostname, address, public_url, app_version, commit_hash,
		installation_secret_version, server_security_encryption_key_version, cookie_signing_key_version,
		csrf_token_secret_version, learned_origins_version, state, last_seen, joined_at
		FROM cluster_nodes ORDER BY node_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	nodes := make([]Node, 0)
	for rows.Next() {
		var node Node
		var lastSeen, joinedAt any
		if err := rows.Scan(&node.ID, &node.DisplayName, &node.Hostname, &node.Address, &node.PublicURL,
			&node.AppVersion, &node.CommitHash, &node.InstallationSecretVersion,
			&node.EncryptionKeyVersion, &node.CookieSigningKeyVersion,
			&node.CSRFTokenSecretVersion, &node.LearnedOriginsVersion,
			&node.State, &lastSeen, &joinedAt); err != nil {
			return nil, err
		}
		node.LastSeen = toTime(lastSeen)
		node.JoinedAt = toTime(joinedAt)
		nodes = append(nodes, node)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return nodes, nil
}

// StickyPrimaryNodeAt returns the healthy recorded primary when possible,
// otherwise the deterministic lowest-ID healthy node.
func StickyPrimaryNodeAt(nodes []Node, primaryID string, now time.Time) (Node, bool) {
	for _, node := range nodes {
		if node.ID == primaryID && node.EffectiveState(now) == NodeHealthy {
			return node, true
		}
	}
	return PrimaryNodeAt(nodes, now)
}
