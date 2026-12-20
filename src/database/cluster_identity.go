package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	clusterIDStateKey   = "cluster.id"
	clusterNameStateKey = "cluster.name"
)

// ClusterIdentity is the stable, shared identity of one cluster.
type ClusterIdentity struct {
	ID   string
	Name string
}

// EnsureClusterIdentity creates identity once and returns the persisted value.
// The application name supplies the initial display name; the random ID is
// retained in srv_cluster_state across process restarts and node joins.
func EnsureClusterIdentity(ctx context.Context, db *DB, applicationName string) (ClusterIdentity, error) {
	if db == nil || strings.TrimSpace(applicationName) == "" {
		return ClusterIdentity{}, errors.New("database: invalid cluster identity")
	}
	if err := requireClusterConfigDB(db); err != nil {
		return ClusterIdentity{}, err
	}
	if identity, err := ReadClusterIdentity(ctx, db); err == nil {
		return identity, nil
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return ClusterIdentity{}, fmt.Errorf("database: generate cluster identity: %w", err)
	}
	candidate := ClusterIdentity{ID: "cluster_" + hex.EncodeToString(random[:]), Name: strings.TrimSpace(applicationName)}
	idValue, _ := json.Marshal(candidate.ID)
	nameValue, _ := json.Marshal(candidate.Name)
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		for key, value := range map[string]string{clusterIDStateKey: string(idValue), clusterNameStateKey: string(nameValue)} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO srv_cluster_state (key, node_id, value, updated_at) VALUES (?, '', ?, ?) ON CONFLICT (key, node_id) DO NOTHING`, key, value, FormatTime(time.Now().UTC())); err != nil {
				return fmt.Errorf("database: initialize cluster identity: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return ClusterIdentity{}, err
	}
	return ReadClusterIdentity(ctx, db)
}

// ReadClusterIdentity returns the persisted cluster ID and display name.
func ReadClusterIdentity(ctx context.Context, db *DB) (ClusterIdentity, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return ClusterIdentity{}, err
	}
	var encodedID, encodedName string
	if err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&encodedID)
	}, `SELECT value FROM srv_cluster_state WHERE key = ? AND node_id = ''`, clusterIDStateKey); err != nil {
		return ClusterIdentity{}, fmt.Errorf("database: read cluster ID: %w", err)
	}
	if err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&encodedName)
	}, `SELECT value FROM srv_cluster_state WHERE key = ? AND node_id = ''`, clusterNameStateKey); err != nil {
		return ClusterIdentity{}, fmt.Errorf("database: read cluster name: %w", err)
	}
	var identity ClusterIdentity
	if json.Unmarshal([]byte(encodedID), &identity.ID) != nil || json.Unmarshal([]byte(encodedName), &identity.Name) != nil || identity.ID == "" || identity.Name == "" {
		return ClusterIdentity{}, errors.New("database: invalid stored cluster identity")
	}
	return identity, nil
}
