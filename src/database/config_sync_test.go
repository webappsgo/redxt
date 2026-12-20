package database

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestClusterConfigRevisionWritesAndSnapshot(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	// SQLite backs the test connection; the wrapper's driver marks this as the
	// remote PostgreSQL path while retaining SQLite's compatible test SQL.
	db.driver = DriverPostgres
	ctx := context.Background()
	if err := ensureClusterConfigSchema(ctx, db); err != nil {
		t.Fatalf("ensureClusterConfigSchema: %v", err)
	}
	if err := ensureClusterConfigSchema(ctx, db); err != nil {
		t.Fatalf("ensureClusterConfigSchema second run: %v", err)
	}
	initial, err := ReadClusterConfig(ctx, db)
	if err != nil {
		t.Fatalf("ReadClusterConfig: %v", err)
	}
	if initial.Version != 0 || len(initial.Entries) != 0 {
		t.Fatalf("initial snapshot = %+v, want empty version 0", initial)
	}
	revision, err := WriteClusterConfig(ctx, db, "server.branding.title", `"Example"`, "admin", 0)
	if err != nil || revision != 1 {
		t.Fatalf("insert revision=%d err=%v, want revision 1", revision, err)
	}
	if _, err := WriteClusterConfig(ctx, db, "server.branding.title", `"Stale"`, "node:test", 0); !errors.Is(err, ErrConfigRevisionConflict) {
		t.Fatalf("stale insert error=%v, want conflict", err)
	}
	revision, err = WriteClusterConfig(ctx, db, "server.branding.title", `"Updated"`, "admin", 1)
	if err != nil || revision != 2 {
		t.Fatalf("update revision=%d err=%v, want revision 2", revision, err)
	}
	if _, err := WriteClusterConfig(ctx, db, "server.branding.tagline", `not-json`, "admin", 0); err == nil {
		t.Fatal("invalid JSON config value was accepted")
	}
	final, err := ReadClusterConfig(ctx, db)
	if err != nil {
		t.Fatalf("ReadClusterConfig after writes: %v", err)
	}
	if final.Version != 2 || len(final.Entries) != 1 || final.Entries[0].Value != `"Updated"` || final.Entries[0].Revision != 2 || final.Entries[0].UpdatedBy != "admin" {
		t.Fatalf("final snapshot = %+v", final)
	}
}

func TestInitializeClusterConfigRecordsPrimaryAtomically(t *testing.T) {
	db := openServerDB(t)
	ctx := context.Background()
	if err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		return initializeClusterPrimaryTx(ctx, tx, "z-initial", time.Now().UTC())
	}); err != nil {
		t.Fatalf("initializeClusterPrimaryTx: %v", err)
	}
	var primaryID string
	if err := db.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE key = ? AND node_id = ''`, clusterPrimaryStateKey).Scan(&primaryID); err != nil {
		t.Fatalf("read initialized primary: %v", err)
	}
	if primaryID != "z-initial" {
		t.Fatalf("initialized primary = %q, want z-initial", primaryID)
	}
}

func TestClusterConfigRequiresRemoteDatabase(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	if _, err := ReadClusterConfig(context.Background(), db); err == nil {
		t.Fatal("ReadClusterConfig accepted single-instance SQLite")
	}
	if _, err := WriteClusterConfig(context.Background(), db, "setting", `true`, "admin", 0); err == nil {
		t.Fatal("WriteClusterConfig accepted single-instance SQLite")
	}
}
