package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

var ErrClusterSecretConflict = errors.New("database: shared secret version conflict")

func clusterSecretRevisionSeedStatement(driver string) string {
	switch driver {
	case DriverMySQL:
		return "INSERT IGNORE INTO srv_secret_revisions (`key`, version, updated_by, updated_at)\n" +
			"SELECT secrets.`key`, secrets.version, secrets.updated_by, secrets.updated_at FROM srv_secrets AS secrets"
	case DriverMSSQL:
		return `INSERT INTO dbo.srv_secret_revisions ([key], version, updated_by, updated_at)
			SELECT secrets.[key], secrets.version, secrets.updated_by, secrets.updated_at FROM dbo.srv_secrets AS secrets
			WHERE NOT EXISTS (SELECT 1 FROM dbo.srv_secret_revisions AS revisions WITH (UPDLOCK, HOLDLOCK) WHERE revisions.[key] = secrets.[key])`
	default:
		return `INSERT INTO srv_secret_revisions (key, version, updated_by, updated_at)
			SELECT secrets.key, secrets.version, secrets.updated_by, secrets.updated_at FROM srv_secrets AS secrets
			WHERE NOT EXISTS (SELECT 1 FROM srv_secret_revisions AS revisions WHERE revisions.key = secrets.key)`
	}
}

// ClusterSecretEntry is one encrypted secret shared by a cluster.
type ClusterSecretEntry struct {
	Key       string
	ValueEnc  string
	Version   int64
	UpdatedBy string
}

// ClusterSecretsSnapshot is a consistent view of shared secrets and its version.
type ClusterSecretsSnapshot struct {
	Version   int64
	Entries   []ClusterSecretEntry
	Revisions map[string]int64
}

// ErrClusterSecretConflict reports that a local secret edit lost to a newer
// cluster version before it could be published.
func ensureClusterSecretsSchema(ctx context.Context, db *DB) error {
	if db == nil || db.IsSQLite() || (db.Driver() != DriverPostgres && db.Driver() != DriverMySQL && db.Driver() != DriverMSSQL) {
		return nil
	}
	if err := ensureSchema(ctx, db, "cluster secrets", []string{
		`CREATE TABLE IF NOT EXISTS srv_secrets (
				key VARCHAR(255) PRIMARY KEY,
				value_enc TEXT NOT NULL,
				version BIGINT NOT NULL DEFAULT 1,
				updated_by VARCHAR(255) NOT NULL DEFAULT '',
				updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
		`CREATE TABLE IF NOT EXISTS srv_secrets_meta (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				version BIGINT NOT NULL DEFAULT 0,
				updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
		`CREATE TABLE IF NOT EXISTS srv_secret_revisions (
				key VARCHAR(255) PRIMARY KEY,
				version BIGINT NOT NULL,
				updated_by VARCHAR(255) NOT NULL DEFAULT '',
				updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`,
	}); err != nil {
		return err
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		seedMeta := `INSERT INTO srv_secrets_meta (id, version) VALUES (1, 0) ON CONFLICT (id) DO NOTHING`
		seedRevisions := clusterSecretRevisionSeedStatement(db.Driver())
		switch db.Driver() {
		case DriverMySQL:
			seedMeta = `INSERT INTO srv_secrets_meta (id, version) VALUES (1, 0) ON DUPLICATE KEY UPDATE id = id`
		case DriverMSSQL:
			seedMeta = `IF NOT EXISTS (SELECT 1 FROM dbo.srv_secrets_meta WITH (UPDLOCK, HOLDLOCK) WHERE id = 1)
				INSERT INTO dbo.srv_secrets_meta (id, version) VALUES (1, 0)`
		}
		for _, statement := range []string{seedMeta, seedRevisions} {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("database: initialize cluster secrets schema: %w", err)
			}
		}
		return nil
	})
}

// ReadClusterSecrets returns the encrypted secret rows at one database version.
func ReadClusterSecrets(ctx context.Context, db *DB) (ClusterSecretsSnapshot, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return ClusterSecretsSnapshot{}, err
	}
	var snapshot ClusterSecretsSnapshot
	snapshot.Revisions = make(map[string]int64)
	err := WithTransactionOpts(ctx, db, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id = 1`).Scan(&snapshot.Version); err != nil {
			return fmt.Errorf("database: read cluster secrets version: %w", err)
		}
		rows, err := tx.QueryContext(ctx, `SELECT key, value_enc, version, updated_by FROM srv_secrets ORDER BY key`)
		if err != nil {
			return fmt.Errorf("database: read cluster secrets: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var entry ClusterSecretEntry
			if err := rows.Scan(&entry.Key, &entry.ValueEnc, &entry.Version, &entry.UpdatedBy); err != nil {
				return fmt.Errorf("database: scan cluster secret: %w", err)
			}
			snapshot.Entries = append(snapshot.Entries, entry)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("database: read cluster secret rows: %w", err)
		}
		revisions, err := tx.QueryContext(ctx, `SELECT key, version FROM srv_secret_revisions ORDER BY key`)
		if err != nil {
			return fmt.Errorf("database: read cluster secret revisions: %w", err)
		}
		defer func() { _ = revisions.Close() }()
		for revisions.Next() {
			var key string
			var version int64
			if err := revisions.Scan(&key, &version); err != nil {
				return fmt.Errorf("database: scan cluster secret revision: %w", err)
			}
			snapshot.Revisions[key] = version
		}
		if err := revisions.Err(); err != nil {
			return fmt.Errorf("database: read cluster secret revisions: %w", err)
		}
		return nil
	})
	if err != nil {
		return ClusterSecretsSnapshot{}, err
	}
	return snapshot, nil
}

// InitializeClusterSecrets seeds an empty shared table from one node's already
// encrypted secrets file. The encryption key is never included in values.
func InitializeClusterSecrets(ctx context.Context, db *DB, values map[string]string, updatedBy string) (bool, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return false, err
	}
	if err := validateClusterSecrets(values, updatedBy); err != nil {
		return false, err
	}
	initialized := false
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if db.Path() == "" {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext(?))`, "webappsgo/redxt/srv_secrets/init"); err != nil {
				return fmt.Errorf("database: lock cluster secrets initialization: %w", err)
			}
		}
		var count int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_secrets`).Scan(&count); err != nil {
			return fmt.Errorf("database: inspect cluster secrets initialization: %w", err)
		}
		if count != 0 || len(values) == 0 {
			return nil
		}
		keys := make([]string, 0, len(values))
		for key := range values {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO srv_secrets (key, value_enc, version, updated_by, updated_at) VALUES (?, ?, 1, ?, CURRENT_TIMESTAMP)`,
				key, values[key], updatedBy); err != nil {
				return fmt.Errorf("database: seed cluster secret %s: %w", key, err)
			}
			if err := recordClusterSecretRevision(ctx, tx, key, 1, updatedBy); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version = 1, updated_at = CURRENT_TIMESTAMP WHERE id = 1`); err != nil {
			return fmt.Errorf("database: set initial cluster secrets version: %w", err)
		}
		initialized = true
		return nil
	})
	return initialized, err
}

// WriteClusterSecret writes one encrypted secret, making it the newest value
// when concurrent nodes change the same key.
func WriteClusterSecret(ctx context.Context, db *DB, key, valueEnc, updatedBy string) (ClusterSecretEntry, error) {
	values := map[string]string{key: valueEnc}
	if err := requireClusterConfigDB(db); err != nil {
		return ClusterSecretEntry{}, err
	}
	if err := validateClusterSecrets(values, updatedBy); err != nil {
		return ClusterSecretEntry{}, err
	}
	var entry ClusterSecretEntry
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if db.Path() == "" {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext(?))`, "webappsgo/redxt/srv_secrets/write"); err != nil {
				return fmt.Errorf("database: lock cluster secrets write: %w", err)
			}
		}
		var version int64
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id = 1`).Scan(&version); err != nil {
			return fmt.Errorf("database: lock cluster secrets version: %w", err)
		}
		entry = ClusterSecretEntry{Key: key, ValueEnc: valueEnc, Version: version + 1, UpdatedBy: updatedBy}
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1`, entry.Version); err != nil {
			return fmt.Errorf("database: advance cluster secrets version: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO srv_secrets (key, value_enc, version, updated_by, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
			 ON CONFLICT (key) DO UPDATE SET value_enc = excluded.value_enc, version = excluded.version, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP`,
			key, valueEnc, entry.Version, updatedBy); err != nil {
			return fmt.Errorf("database: write cluster secret %s: %w", key, err)
		}
		if err := recordClusterSecretRevision(ctx, tx, key, entry.Version, updatedBy); err != nil {
			return err
		}
		return nil
	})
	return entry, err
}

// WriteClusterSecrets publishes a related group of encrypted values at one
// shared version so readers cannot observe a partially updated keypair.
func WriteClusterSecrets(ctx context.Context, db *DB, values map[string]string, updatedBy string) (ClusterSecretsSnapshot, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return ClusterSecretsSnapshot{}, err
	}
	if len(values) == 0 {
		return ClusterSecretsSnapshot{}, errors.New("database: cluster secret write requires values")
	}
	if err := validateClusterSecrets(values, updatedBy); err != nil {
		return ClusterSecretsSnapshot{}, err
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var snapshot ClusterSecretsSnapshot
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if db.Path() == "" {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext(?))`, "webappsgo/redxt/srv_secrets/write"); err != nil {
				return fmt.Errorf("database: lock cluster secrets write: %w", err)
			}
		}
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id = 1`).Scan(&snapshot.Version); err != nil {
			return fmt.Errorf("database: lock cluster secrets version: %w", err)
		}
		snapshot.Version++
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1`, snapshot.Version); err != nil {
			return fmt.Errorf("database: advance cluster secrets version: %w", err)
		}
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO srv_secrets (key, value_enc, version, updated_by, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
				 ON CONFLICT (key) DO UPDATE SET value_enc = excluded.value_enc, version = excluded.version, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP`,
				key, values[key], snapshot.Version, updatedBy); err != nil {
				return fmt.Errorf("database: write cluster secret %s: %w", key, err)
			}
			if err := recordClusterSecretRevision(ctx, tx, key, snapshot.Version, updatedBy); err != nil {
				return err
			}
			snapshot.Entries = append(snapshot.Entries, ClusterSecretEntry{Key: key, ValueEnc: values[key], Version: snapshot.Version, UpdatedBy: updatedBy})
		}
		return nil
	})
	if err != nil {
		return ClusterSecretsSnapshot{}, err
	}
	return snapshot, nil
}

// InitializeClusterSecretValues seeds a related group only when none of the
// named keys exist, preserving any value already published by another node.
func InitializeClusterSecretValues(ctx context.Context, db *DB, values map[string]string, updatedBy string) (bool, int64, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return false, 0, err
	}
	if len(values) == 0 {
		return false, 0, errors.New("database: cluster secret initialization requires values")
	}
	if err := validateClusterSecrets(values, updatedBy); err != nil {
		return false, 0, err
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	initialized := false
	var version int64
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if db.Path() == "" {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext(?))`, "webappsgo/redxt/srv_secrets/write"); err != nil {
				return fmt.Errorf("database: lock cluster secret initialization: %w", err)
			}
		}
		for _, key := range keys {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_secrets WHERE key = ?`, key).Scan(&count); err != nil {
				return fmt.Errorf("database: inspect cluster secret %s: %w", key, err)
			}
			if count != 0 {
				return nil
			}
		}
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id = 1`).Scan(&version); err != nil {
			return fmt.Errorf("database: read cluster secret version: %w", err)
		}
		version++
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1`, version); err != nil {
			return fmt.Errorf("database: advance cluster secret version: %w", err)
		}
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO srv_secrets (key, value_enc, version, updated_by, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)`,
				key, values[key], version, updatedBy); err != nil {
				return fmt.Errorf("database: initialize cluster secret %s: %w", key, err)
			}
			if err := recordClusterSecretRevision(ctx, tx, key, version, updatedBy); err != nil {
				return err
			}
		}
		initialized = true
		return nil
	})
	if err != nil {
		return false, 0, err
	}
	return initialized, version, nil
}

// DeleteClusterSecrets removes related values at one shared revision.
func DeleteClusterSecrets(ctx context.Context, db *DB, keys []string, updatedBy string) (int64, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return 0, err
	}
	if strings.TrimSpace(updatedBy) != updatedBy || updatedBy == "" || len(keys) == 0 {
		return 0, errors.New("database: invalid cluster secret deletion")
	}
	ordered := append([]string(nil), keys...)
	sort.Strings(ordered)
	for i, key := range ordered {
		if strings.TrimSpace(key) != key || key == "" || key == "security.encryption_key" || i > 0 && ordered[i-1] == key {
			return 0, errors.New("database: invalid cluster secret deletion")
		}
	}
	var version int64
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if db.Path() == "" {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext(?))`, "webappsgo/redxt/srv_secrets/write"); err != nil {
				return fmt.Errorf("database: lock cluster secrets delete: %w", err)
			}
		}
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id = 1`).Scan(&version); err != nil {
			return fmt.Errorf("database: lock cluster secrets version: %w", err)
		}
		version++
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1`, version); err != nil {
			return fmt.Errorf("database: advance cluster secrets version: %w", err)
		}
		for _, key := range ordered {
			if _, err := tx.ExecContext(ctx, `DELETE FROM srv_secrets WHERE key = ?`, key); err != nil {
				return fmt.Errorf("database: delete cluster secret %s: %w", key, err)
			}
			if err := recordClusterSecretRevision(ctx, tx, key, version, updatedBy); err != nil {
				return err
			}
		}
		return nil
	})
	return version, err
}

// DeleteClusterSecret removes one value and advances the shared version.
func DeleteClusterSecret(ctx context.Context, db *DB, key, updatedBy string) (int64, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return 0, err
	}
	if strings.TrimSpace(key) != key || key == "" || key == "security.encryption_key" || strings.TrimSpace(updatedBy) != updatedBy || updatedBy == "" {
		return 0, errors.New("database: invalid cluster secret key")
	}
	var version int64
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if db.Path() == "" {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext(?))`, "webappsgo/redxt/srv_secrets/write"); err != nil {
				return fmt.Errorf("database: lock cluster secrets delete: %w", err)
			}
		}
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id = 1`).Scan(&version); err != nil {
			return fmt.Errorf("database: lock cluster secrets version: %w", err)
		}
		version++
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1`, version); err != nil {
			return fmt.Errorf("database: advance cluster secrets version: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM srv_secrets WHERE key = ?`, key); err != nil {
			return fmt.Errorf("database: delete cluster secret %s: %w", key, err)
		}
		if err := recordClusterSecretRevision(ctx, tx, key, version, updatedBy); err != nil {
			return err
		}
		return nil
	})
	return version, err
}

// UpdateClusterSecrets applies changed values and removals in one shared
// revision, so a reader never observes a partial secrets-file update.
func UpdateClusterSecrets(ctx context.Context, db *DB, values map[string]string, removed []string, updatedBy string) (int64, error) {
	return UpdateClusterSecretsWithAgentInstructions(ctx, db, values, removed, updatedBy, nil)
}

// UpdateClusterSecretsWithAgentInstructions commits shared secret changes and
// their corresponding agent instructions in one transaction.
func UpdateClusterSecretsWithAgentInstructions(ctx context.Context, db *DB, values map[string]string, removed []string, updatedBy string, batches []AgentInstructionBatch) (int64, error) {
	return updateClusterSecretsWithAgentInstructions(ctx, db, values, removed, updatedBy, batches, nil, nil)
}

// UpdateClusterSecretsWithAgentInstructionsAtVersion applies a write only
// when the shared secret revision still matches the caller's snapshot.
func UpdateClusterSecretsWithAgentInstructionsAtVersion(ctx context.Context, db *DB, values map[string]string, removed []string, updatedBy string, batches []AgentInstructionBatch, expectedVersion int64) (int64, error) {
	return updateClusterSecretsWithAgentInstructions(ctx, db, values, removed, updatedBy, batches, nil, &expectedVersion)
}

// AgentInstructionBatchFactory builds transaction-scoped instruction batches.
type AgentInstructionBatchFactory func(context.Context, *sql.Tx) ([]AgentInstructionBatch, error)

// UpdateClusterSecretsWithAgentInstructionFactoryAtVersion writes secrets and
// batches enumerated from the same transaction after checking its snapshot.
func UpdateClusterSecretsWithAgentInstructionFactoryAtVersion(ctx context.Context, db *DB, values map[string]string, updatedBy string, expectedVersion int64, factory AgentInstructionBatchFactory) (int64, error) {
	if factory == nil {
		return 0, errors.New("database: agent instruction batch factory is required")
	}
	return updateClusterSecretsWithAgentInstructions(ctx, db, values, nil, updatedBy, nil, factory, &expectedVersion)
}

func updateClusterSecretsWithAgentInstructions(ctx context.Context, db *DB, values map[string]string, removed []string, updatedBy string, batches []AgentInstructionBatch, factory AgentInstructionBatchFactory, expectedVersion *int64) (int64, error) {
	if err := requireClusterConfigDB(db); err != nil {
		return 0, err
	}
	if err := validateClusterSecrets(values, updatedBy); err != nil {
		return 0, err
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	deletes := append([]string(nil), removed...)
	sort.Strings(deletes)
	for i, key := range deletes {
		if strings.TrimSpace(key) != key || key == "" || key == "security.encryption_key" || i > 0 && deletes[i-1] == key {
			return 0, errors.New("database: invalid cluster secret removal")
		}
		if _, alsoWritten := values[key]; alsoWritten {
			return 0, errors.New("database: cluster secret cannot be written and removed")
		}
	}
	if len(keys) == 0 && len(deletes) == 0 {
		var version int64
		err := db.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id = 1`).Scan(&version)
		return version, err
	}
	var version int64
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		if db.Path() == "" {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext(?))`, "webappsgo/redxt/srv_secrets/write"); err != nil {
				return fmt.Errorf("database: lock cluster secrets update: %w", err)
			}
		}
		if err := tx.QueryRowContext(ctx, `SELECT version FROM srv_secrets_meta WHERE id = 1`).Scan(&version); err != nil {
			return fmt.Errorf("database: lock cluster secrets version: %w", err)
		}
		if expectedVersion != nil && version != *expectedVersion {
			return ErrClusterSecretConflict
		}
		version++
		if _, err := tx.ExecContext(ctx, `UPDATE srv_secrets_meta SET version = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1`, version); err != nil {
			return fmt.Errorf("database: advance cluster secrets version: %w", err)
		}
		for _, key := range keys {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO srv_secrets (key, value_enc, version, updated_by, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
				 ON CONFLICT (key) DO UPDATE SET value_enc = excluded.value_enc, version = excluded.version, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP`,
				key, values[key], version, updatedBy); err != nil {
				return fmt.Errorf("database: update cluster secret %s: %w", key, err)
			}
			if err := recordClusterSecretRevision(ctx, tx, key, version, updatedBy); err != nil {
				return err
			}
		}
		for _, key := range deletes {
			if _, err := tx.ExecContext(ctx, `DELETE FROM srv_secrets WHERE key = ?`, key); err != nil {
				return fmt.Errorf("database: remove cluster secret %s: %w", key, err)
			}
			if err := recordClusterSecretRevision(ctx, tx, key, version, updatedBy); err != nil {
				return err
			}
		}
		if factory != nil {
			var err error
			batches, err = factory(ctx, tx)
			if err != nil {
				return err
			}
		}
		return appendAgentInstructionBatchesTx(ctx, tx, batches)
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}

func recordClusterSecretRevision(ctx context.Context, tx *sql.Tx, key string, version int64, updatedBy string) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO srv_secret_revisions (key, version, updated_by, updated_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP)
		 ON CONFLICT (key) DO UPDATE SET version = excluded.version, updated_by = excluded.updated_by, updated_at = CURRENT_TIMESTAMP`,
		key, version, updatedBy); err != nil {
		return fmt.Errorf("database: record cluster secret revision %s: %w", key, err)
	}
	return nil
}

func validateClusterSecrets(values map[string]string, updatedBy string) error {
	if strings.TrimSpace(updatedBy) != updatedBy || updatedBy == "" {
		return errors.New("database: invalid cluster secret writer")
	}
	for key, value := range values {
		if strings.TrimSpace(key) != key || key == "" || key == "security.encryption_key" || strings.TrimSpace(value) == "" {
			return errors.New("database: invalid cluster secret value")
		}
	}
	return nil
}
