package database

import (
	"context"
	"fmt"
)

type migrationStep struct {
	version string
	apply   func(context.Context, *DB) error
}

var migrationSteps = []migrationStep{}

// RunMigrations applies the ordered specification steps newer than installed.
// The shipped list is empty while application resets replace data conversion.
func RunMigrations(ctx context.Context, db *DB, installed string) error {
	return runMigrationSteps(ctx, db, installed, migrationSteps, recordMigrationVersion)
}

func runMigrationSteps(ctx context.Context, db *DB, installed string, steps []migrationStep, record func(context.Context, *DB, string) error) error {
	if len(steps) == 0 {
		return nil
	}
	if db == nil {
		return fmt.Errorf("database migrations: database is required")
	}
	for _, step := range steps {
		if step.version == "" || step.apply == nil {
			return fmt.Errorf("database migrations: invalid step")
		}
		if step.version <= installed {
			continue
		}
		if err := step.apply(ctx, db); err != nil {
			return fmt.Errorf("database migration %s: %w", step.version, err)
		}
		if err := record(ctx, db, step.version); err != nil {
			return fmt.Errorf("database migration %s: record version: %w", step.version, err)
		}
		installed = step.version
	}
	return nil
}

func recordMigrationVersion(ctx context.Context, db *DB, version string) error {
	table := ResetTableName(db, "server_state")
	keyColumn := ResetStateKeyColumn(db)
	query := "INSERT INTO " + table + " (" + keyColumn + ", value, updated_at) VALUES ('spec_version', ?, CURRENT_TIMESTAMP) ON CONFLICT (" + keyColumn + ") DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
	if db.Driver() == DriverMySQL {
		query = "INSERT INTO " + table + " (" + keyColumn + ", value, updated_at) VALUES ('spec_version', ?, CURRENT_TIMESTAMP) ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = VALUES(updated_at)"
	} else if db.Driver() == DriverMSSQL {
		query = "MERGE " + table + " AS target USING (SELECT 'spec_version' AS [key], @p1 AS value, CONVERT(varchar(30), SYSUTCDATETIME(), 126) AS updated_at) AS source ON target.[key] = source.[key] WHEN MATCHED THEN UPDATE SET value = source.value, updated_at = source.updated_at WHEN NOT MATCHED THEN INSERT ([key], value, updated_at) VALUES (source.[key], source.value, source.updated_at);"
	}
	_, err := ExecContext(ctx, db, TimeoutWrite, query, version)
	return err
}
