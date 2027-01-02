package database

import (
	"context"
	"errors"
	"testing"
)

func TestMigrationListIsEmptyAndRunnerDoesNothing(t *testing.T) {
	if len(migrationSteps) != 0 {
		t.Fatalf("shipped migration list has %d steps", len(migrationSteps))
	}
	if err := RunMigrations(context.Background(), nil, ""); err != nil {
		t.Fatalf("empty migration runner: %v", err)
	}
}

func TestMigrationRunnerFixtureRecordsOnlySuccessfulSteps(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	var applied []string
	var recorded []string
	steps := []migrationStep{
		{version: "202701010100", apply: func(context.Context, *DB) error {
			applied = append(applied, "202701010100")
			return nil
		}},
		{version: "202701010200", apply: func(context.Context, *DB) error {
			applied = append(applied, "202701010200")
			return errors.New("fixture failure")
		}},
		{version: "202701010300", apply: func(context.Context, *DB) error {
			applied = append(applied, "202701010300")
			return nil
		}},
	}
	record := func(_ context.Context, _ *DB, version string) error {
		recorded = append(recorded, version)
		return nil
	}
	err := runMigrationSteps(ctx, db, "202701010000", steps, record)
	if err == nil || err.Error() != "database migration 202701010200: fixture failure" {
		t.Fatalf("runMigrationSteps error = %v", err)
	}
	if len(applied) != 2 || applied[0] != "202701010100" || applied[1] != "202701010200" {
		t.Fatalf("applied steps = %v", applied)
	}
	if len(recorded) != 1 || recorded[0] != "202701010100" {
		t.Fatalf("recorded versions = %v", recorded)
	}
	steps[1].apply = func(context.Context, *DB) error {
		applied = append(applied, "202701010200")
		return nil
	}
	if err := runMigrationSteps(ctx, db, recorded[0], steps[1:], record); err != nil {
		t.Fatalf("retry failed fixture step: %v", err)
	}
	if len(applied) != 4 || applied[2] != "202701010200" || applied[3] != "202701010300" {
		t.Fatalf("applied steps after retry = %v", applied)
	}
	if len(recorded) != 3 || recorded[1] != "202701010200" || recorded[2] != "202701010300" {
		t.Fatalf("recorded versions after retry = %v", recorded)
	}
}
