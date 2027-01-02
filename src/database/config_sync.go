package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

var ErrConfigRevisionConflict = errors.New("database: shared config revision conflict")

// ClusterConfigEntry is one shared configuration key as stored by a cluster.
type ClusterConfigEntry struct {
	Key       string
	Value     string
	Revision  int64
	UpdatedBy string
}

// ClusterConfigSnapshot contains the current rows and their database-wide version.
type ClusterConfigSnapshot struct {
	Version int64
	Entries []ClusterConfigEntry
}

func ensureClusterConfigSchema(ctx context.Context, db *DB) error {
	if db == nil || db.IsSQLite() || (db.Driver() != DriverPostgres && db.Driver() != DriverMySQL && db.Driver() != DriverMSSQL) {
		return nil
	}
	if err := ensureSchema(ctx, db, "cluster config", []string{
		`CREATE TABLE IF NOT EXISTS srv_config (
				key VARCHAR(255) PRIMARY KEY,
				value TEXT NOT NULL,
				revision BIGINT NOT NULL DEFAULT 1,
				updated_by VARCHAR(255) NOT NULL DEFAULT 'admin',
				updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
		`CREATE TABLE IF NOT EXISTS srv_config_meta (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				version BIGINT NOT NULL DEFAULT 0,
				updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
	}); err != nil {
		return err
	}
	seed := `INSERT INTO srv_config_meta (id, version) VALUES (1, 0) ON CONFLICT (id) DO NOTHING`
	switch db.Driver() {
	case DriverMySQL:
		seed = `INSERT INTO srv_config_meta (id, version) VALUES (1, 0) ON DUPLICATE KEY UPDATE id = id`
	case DriverMSSQL:
		seed = `IF NOT EXISTS (SELECT 1 FROM dbo.srv_config_meta WHERE id = 1) INSERT INTO dbo.srv_config_meta (id, version) VALUES (1, 0)`
	}
	if _, err := db.ExecContext(ctx, seed); err != nil {
		return fmt.Errorf("database: initialize cluster config schema: %w", err)
	}
	return nil
}

// ReadClusterConfig returns the current shared settings and global change version.
func ReadClusterConfig(ctx context.Context, db *DB) (ClusterConfigSnapshot, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return ClusterConfigSnapshot{}, err
	}
	var snapshot ClusterConfigSnapshot
	err := WithTransactionOpts(ctx, db, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_config_meta WHERE id = 1`).Scan(&snapshot.Version); err != nil {
			return fmt.Errorf("database: read cluster config version: %w", err)
		}
		rows, err := tx.QueryContext(ctx, `SELECT key, value, revision, updated_by FROM srv_config ORDER BY key`)
		if err != nil {
			return fmt.Errorf("database: read cluster config: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var entry ClusterConfigEntry
			if err := rows.Scan(&entry.Key, &entry.Value, &entry.Revision, &entry.UpdatedBy); err != nil {
				return fmt.Errorf("database: scan cluster config: %w", err)
			}
			snapshot.Entries = append(snapshot.Entries, entry)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("database: read cluster config rows: %w", err)
		}
		return nil
	})
	if err != nil {
		return ClusterConfigSnapshot{}, err
	}
	return snapshot, nil
}

// InitializeClusterConfig seeds an empty PostgreSQL cluster with one node's
// already merged, shared values. A transaction-scoped advisory lock makes the
// first writer unique across simultaneous node starts.
func InitializeClusterConfig(ctx context.Context, db *DB, values map[string]string, updatedBy string) (bool, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return false, err
	}
	if err := validateClusterConfigValues(values, updatedBy); err != nil {
		return false, err
	}
	initialized := false
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext(?))`, "webappsgo/redxt/srv_config/init"); err != nil {
			return fmt.Errorf("database: lock cluster config initialization: %w", err)
		}
		if err := seedClusterConfigIfEmpty(ctx, tx, values, updatedBy, &initialized); err != nil {
			return err
		}
		if initialized && strings.HasPrefix(updatedBy, "node:") {
			nodeID := strings.TrimPrefix(updatedBy, "node:")
			if nodeID == "" {
				return errors.New("database: initial cluster primary node ID is required")
			}
			if err := initializeClusterPrimaryTx(ctx, tx, nodeID, time.Now().UTC()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return initialized, nil
}

func seedClusterConfigIfEmpty(ctx context.Context, tx *sql.Tx, values map[string]string, updatedBy string, initialized *bool) error {
	var count int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_config`).Scan(&count); err != nil {
		return fmt.Errorf("database: inspect cluster config initialization: %w", err)
	}
	if count != 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO srv_config (key, value, revision, updated_by, updated_at) VALUES (?, ?, 1, ?, CURRENT_TIMESTAMP)`, key, values[key], updatedBy); err != nil {
			return fmt.Errorf("database: seed shared config %s: %w", key, err)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE srv_config_meta SET version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = 1`); err != nil {
		return fmt.Errorf("database: set initial cluster config version: %w", err)
	}
	*initialized = true
	return nil
}

// WriteClusterConfig stores one JSON value using the caller's observed row revision.
// A revision of zero means the caller observed that the key did not exist.
func WriteClusterConfig(ctx context.Context, db *DB, key, value, updatedBy string, observedRevision int64) (int64, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return 0, err
	}
	if key != strings.TrimSpace(key) {
		return 0, errors.New("database: invalid shared config write")
	}
	updatedBy = strings.TrimSpace(updatedBy)
	if key == "" || len(key) > 255 || updatedBy == "" || len(updatedBy) > 255 || observedRevision < 0 || !json.Valid([]byte(value)) {
		return 0, errors.New("database: invalid shared config write")
	}
	var revision int64
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if observedRevision == 0 {
			result, err := tx.ExecContext(ctx, `INSERT INTO srv_config (key, value, revision, updated_by, updated_at) VALUES (?, ?, 1, ?, CURRENT_TIMESTAMP) ON CONFLICT (key) DO NOTHING`, key, value, updatedBy)
			if err != nil {
				return fmt.Errorf("database: insert cluster config: %w", err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("database: inspect cluster config insert: %w", err)
			}
			if changed == 0 {
				return ErrConfigRevisionConflict
			}
			revision = 1
		} else {
			result, err := tx.ExecContext(ctx, `UPDATE srv_config SET value = ?, revision = revision + 1, updated_by = ?, updated_at = CURRENT_TIMESTAMP WHERE key = ? AND revision = ?`, value, updatedBy, key, observedRevision)
			if err != nil {
				return fmt.Errorf("database: update cluster config: %w", err)
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("database: inspect cluster config update: %w", err)
			}
			if changed == 0 {
				return ErrConfigRevisionConflict
			}
			revision = observedRevision + 1
		}
		result, err := tx.ExecContext(ctx, `UPDATE srv_config_meta SET version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = 1`)
		if err != nil {
			return fmt.Errorf("database: increment cluster config version: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("database: inspect cluster config version: %w", err)
		}
		if changed != 1 {
			return errors.New("database: cluster config metadata row is missing")
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revision, nil
}

func validateClusterConfigValues(values map[string]string, updatedBy string) error {
	updatedBy = strings.TrimSpace(updatedBy)
	if updatedBy == "" || len(updatedBy) > 255 {
		return errors.New("database: invalid shared config actor")
	}
	for key, value := range values {
		if key == "" || key != strings.TrimSpace(key) || len(key) > 255 || !json.Valid([]byte(value)) {
			return fmt.Errorf("database: invalid shared config value for %q", key)
		}
	}
	return nil
}

func requireClusterConfigDB(db *DB) error {
	if db == nil || db.DB == nil || db.Driver() != DriverPostgres {
		return errors.New("database: shared config requires a remote PostgreSQL database")
	}
	return nil
}
