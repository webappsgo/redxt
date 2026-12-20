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

const (
	clusterAPIKeyHashStateKey = "cluster.api_key_hash"
	clusterAPIKeyInitStateKey = "cluster.api_key_initialized"
)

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
	initialized := false
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		var marker string
		err := tx.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key = ? AND node_id = ''`, clusterAPIKeyInitStateKey).Scan(&marker)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read cluster API key initialization state: %w", err)
		}
		var existing string
		err = tx.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key = ? AND node_id = ''`, clusterAPIKeyHashStateKey).Scan(&existing)
		switch {
		case err == nil:
			_, err = tx.ExecContext(ctx, `INSERT INTO srv_cluster_state (key, node_id, value, updated_at) VALUES (?, '', 'true', CURRENT_TIMESTAMP) ON CONFLICT (key, node_id) DO NOTHING`, clusterAPIKeyInitStateKey)
			return err
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("read existing cluster API key hash: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO srv_cluster_state (key, node_id, value, updated_at) VALUES (?, '', ?, CURRENT_TIMESTAMP) ON CONFLICT (key, node_id) DO NOTHING`, clusterAPIKeyHashStateKey, digest); err != nil {
			return fmt.Errorf("insert initial cluster API key hash: %w", err)
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO srv_cluster_state (key, node_id, value, updated_at) VALUES (?, '', 'true', CURRENT_TIMESTAMP) ON CONFLICT (key, node_id) DO NOTHING`, clusterAPIKeyInitStateKey)
		if err != nil {
			return fmt.Errorf("record cluster API key initialization: %w", err)
		}
		rows, err := result.RowsAffected()
		initialized = rows == 1
		return err
	})
	if err != nil {
		return false, fmt.Errorf("database: initialize cluster API key hash: %w", err)
	}
	return initialized, nil
}

// ReplaceClusterAPIKey replaces the stored digest after validating the key.
func ReplaceClusterAPIKey(ctx context.Context, db *DB, key string) error {
	if err := ValidateClusterAPIKey(key); err != nil {
		return err
	}
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO srv_cluster_state (key, node_id, value, updated_at) VALUES (?, '', ?, CURRENT_TIMESTAMP) ON CONFLICT (key, node_id) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP`, clusterAPIKeyHashStateKey, clusterAPIKeyDigest(key)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO srv_cluster_state (key, node_id, value, updated_at) VALUES (?, '', 'true', CURRENT_TIMESTAMP) ON CONFLICT (key, node_id) DO NOTHING`, clusterAPIKeyInitStateKey)
		return err
	})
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

// HasClusterAPIKey reports whether the shared database holds a cluster key digest.
func HasClusterAPIKey(ctx context.Context, db *DB) (bool, error) {
	var exists int
	err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&exists)
	}, `SELECT 1 FROM srv_cluster_state WHERE key = ? AND node_id = ''`, clusterAPIKeyHashStateKey)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("database: check cluster API key state: %w", err)
	}
	return exists == 1, nil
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
