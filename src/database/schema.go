package database

import (
	"context"
	"fmt"
	"strings"
)

// EnsureServerSchema creates and updates every server.db table.
//
// It implements the PART 10 self-creating schema: safe to run on every start,
// safe to run concurrently from several cluster nodes, and never destructive.
// Nothing here drops a table, drops a column, or deletes a row.
func EnsureServerSchema(ctx context.Context, db *DB) error {
	if err := ensureSchema(ctx, db, "server", serverTables, serverUpdates); err != nil {
		return err
	}
	if err := ensureClusterStateSchema(ctx, db); err != nil {
		return fmt.Errorf("database: create cluster state schema: %w", err)
	}
	if err := migrateLegacyLearnedOrigins(ctx, db); err != nil {
		return err
	}
	if err := ensureClusterConfigSchema(ctx, db); err != nil {
		return err
	}
	return ensureClusterSecretsSchema(ctx, db)
}

// EnsureUsersSchema creates and updates every users.db table.
//
// It is idempotent and safe to run from every node on every start. The
// user_sessions migration transactionally rebuilds legacy tables after
// verifying that every preservable session row has been copied.
func EnsureUsersSchema(ctx context.Context, db *DB, legacyTOTPEncryptors ...func(string) (string, int, error)) error {
	if err := prepareLegacyPasswordHistory(ctx, db); err != nil {
		return err
	}
	if err := prepareLegacyTOTPSchema(ctx, db); err != nil {
		return err
	}
	if err := prepareLegacyEmailVerificationSchema(ctx, db); err != nil {
		return err
	}
	if err := ensureSchema(ctx, db, "users", usersTables, usersUpdates); err != nil {
		return err
	}
	if err := migrateUserSessions(ctx, db); err != nil {
		return err
	}
	if err := migrateNotificationPublicIDs(ctx, db); err != nil {
		return err
	}
	if err := migrateLegacyEmailVerifications(ctx, db); err != nil {
		return err
	}
	if err := migrateLegacyPasswordHistory(ctx, db); err != nil {
		return err
	}
	if err := EnsureOrgBlocklistsSchema(ctx, db); err != nil {
		return err
	}
	if err := ensureOrgDatasetsSchema(ctx, db); err != nil {
		return err
	}
	if err := EnsureOrgPoliciesSchema(ctx, db); err != nil {
		return err
	}
	if err := EnsureOrgDHCPSchema(ctx, db); err != nil {
		return err
	}
	if err := EnsureOrgBootSchema(ctx, db); err != nil {
		return err
	}
	if err := EnsureOrgGitSyncSchema(ctx, db); err != nil {
		return err
	}
	if err := migratePrivacyRequestColumns(ctx, db); err != nil {
		return err
	}
	var encryptLegacyTOTP func(string) (string, int, error)
	if len(legacyTOTPEncryptors) > 0 {
		encryptLegacyTOTP = legacyTOTPEncryptors[0]
	}
	if err := migrateLegacyTOTPColumns(ctx, db, encryptLegacyTOTP); err != nil {
		return err
	}
	if err := migrateLegacyRecoveryKeys(ctx, db); err != nil {
		return err
	}
	if err := migratePrivacySubjects(ctx, db); err != nil {
		return err
	}
	if err := migratePrivacyRequestKeys(ctx, db); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO admin_setup_state (id, setup_complete)
		SELECT 1, CASE WHEN EXISTS (SELECT 1 FROM admins) THEN 1 ELSE 0 END
		WHERE NOT EXISTS (SELECT 1 FROM admin_setup_state WHERE id = 1)`); err != nil {
		return fmt.Errorf("database: initialize admin setup state: %w", err)
	}
	return nil
}

// ensureSchema runs the two PART 10 phases against one database.
//
// Phase one creates the base objects inside a transaction, so a partially
// created schema is never left behind by a crash mid-startup. SQLite executes
// DDL transactionally, and the CREATE ... IF NOT EXISTS form makes a second
// node's identical transaction a no-op rather than a conflict.
//
// Phase two applies the additive updates one statement at a time OUTSIDE that
// transaction. This is deliberate: an ALTER TABLE ADD COLUMN for a column that
// already exists is the expected outcome on every start after the first, and
// swallowing that error inside a transaction would still leave the surrounding
// batch at the mercy of drivers that abort a transaction on any statement
// error. Run individually, an ignorable duplicate-column error costs nothing.
//
// The whole run is bounded by TimeoutMigration when the caller's context has
// no deadline of its own.
func ensureSchema(ctx context.Context, db *DB, name string, tables, updates []string) error {
	ctx, cancel := withTimeout(ctx, TimeoutMigration)
	defer cancel()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: %s schema: begin: %w", name, err)
	}
	for _, stmt := range tables {
		if db.Driver() == DriverPostgres {
			stmt = postgresSchemaStatement(stmt)
		}
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("database: %s schema: create table: %w", name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("database: %s schema: commit: %w", name, err)
	}

	for _, stmt := range updates {
		if db.Driver() == DriverPostgres {
			stmt = postgresSchemaStatement(stmt)
		}
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			if isColumnExistsError(err) {
				continue
			}
			return fmt.Errorf("database: %s schema: update: %w", name, err)
		}
	}

	return nil
}

// isColumnExistsError reports whether err is a database's way of saying the
// column or object an additive schema update tried to add is already there.
//
// This is the PART 10 pattern that makes ALTER TABLE ADD COLUMN idempotent
// without a migration table. The comparison is case-insensitive so the same
// check covers every driver's capitalisation:
//
//   - SQLite:     "duplicate column name: x"
//   - PostgreSQL: "column \"x\" of relation \"y\" already exists"
//   - MySQL:      "Duplicate column name 'x'" (error 1060)
func isColumnExistsError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate column") ||
		strings.Contains(msg, "already exists")
}
