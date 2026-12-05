package database

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
)

const clusterAPIKeyHashStateKey = "cluster.api_key_hash"

var ErrInvalidClusterAPIKey = errors.New("database: invalid cluster API key")

// ValidateClusterAPIKey enforces the PART 34 global cluster-key format.
func ValidateClusterAPIKey(key string) error {
	if len(key) < 64 || len(key) > 512 {
		return ErrInvalidClusterAPIKey
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return ErrInvalidClusterAPIKey
		}
	}
	return nil
}

// InitializeClusterAPIKey stores only a SHA-256 digest and never replaces an
// existing key. The bool is true only for the caller that initialized it.
func InitializeClusterAPIKey(ctx context.Context, db *DB, key string) (bool, error) {
	if err := ValidateClusterAPIKey(key); err != nil {
		return false, err
	}
	digest := clusterAPIKeyDigest(key)
	res, err := ExecContext(ctx, db, TimeoutWrite,
		`INSERT INTO srv_cluster_state (key, node_id, value, updated_at)
		 VALUES (?, '', ?, CURRENT_TIMESTAMP)
		 ON CONFLICT (key, node_id) DO NOTHING`,
		clusterAPIKeyHashStateKey, digest)
	if err != nil {
		return false, fmt.Errorf("database: initialize cluster API key hash: %w", err)
	}
	rows, err := res.RowsAffected()
	return rows == 1, err
}

// ReplaceClusterAPIKey replaces the stored digest after validating the key.
func ReplaceClusterAPIKey(ctx context.Context, db *DB, key string) error {
	if err := ValidateClusterAPIKey(key); err != nil {
		return err
	}
	_, err := ExecContext(ctx, db, TimeoutWrite,
		`INSERT INTO srv_cluster_state (key, node_id, value, updated_at)
		 VALUES (?, '', ?, CURRENT_TIMESTAMP)
		 ON CONFLICT (key, node_id) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP`,
		clusterAPIKeyHashStateKey, clusterAPIKeyDigest(key))
	if err != nil {
		return fmt.Errorf("database: replace cluster API key hash: %w", err)
	}
	return nil
}

// RemoveClusterAPIKey removes the digest without exposing whether it existed.
func RemoveClusterAPIKey(ctx context.Context, db *DB) error {
	_, err := ExecContext(ctx, db, TimeoutWrite,
		`DELETE FROM srv_cluster_state WHERE key = ? AND node_id = ''`, clusterAPIKeyHashStateKey)
	if err != nil {
		return fmt.Errorf("database: remove cluster API key hash: %w", err)
	}
	return nil
}

// VerifyClusterAPIKey compares a candidate against the stored digest in
// constant time. Missing keys and database errors both fail closed.
func VerifyClusterAPIKey(ctx context.Context, db *DB, key string) (bool, error) {
	if ValidateClusterAPIKey(key) != nil {
		return false, nil
	}
	var stored string
	err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&stored)
	}, `SELECT value FROM srv_cluster_state WHERE key = ? AND node_id = ''`, clusterAPIKeyHashStateKey)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("database: read cluster API key hash: %w", err)
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(clusterAPIKeyDigest(key))) == 1, nil
}

func clusterAPIKeyDigest(key string) string {
	digest := sha256.Sum256([]byte(key))
	return hex.EncodeToString(digest[:])
}
