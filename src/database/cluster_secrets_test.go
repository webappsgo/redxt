package database

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestClusterSecretInitializationWriteDeleteAndVersioning(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	// Retain the SQLite test connection while exercising the remote schema path.
	db.driver = DriverPostgres
	ctx := context.Background()
	if err := ensureClusterSecretsSchema(ctx, db); err != nil {
		t.Fatalf("ensureClusterSecretsSchema: %v", err)
	}
	initialized, err := InitializeClusterSecrets(ctx, db, map[string]string{
		"server.token":              "enc:v1:encrypted-token",
		"server.agents.signing_key": "enc:v1:encrypted-agent-key",
	}, "node:test")
	if err != nil || !initialized {
		t.Fatalf("InitializeClusterSecrets() = %t, %v", initialized, err)
	}
	initialized, err = InitializeClusterSecrets(ctx, db, map[string]string{"server.token": "enc:v1:other"}, "node:other")
	if err != nil || initialized {
		t.Fatalf("repeat InitializeClusterSecrets() = %t, %v, want false", initialized, err)
	}
	snapshot, err := ReadClusterSecrets(ctx, db)
	if err != nil || snapshot.Version != 1 || len(snapshot.Entries) != 2 {
		t.Fatalf("initial ReadClusterSecrets() = %+v, %v", snapshot, err)
	}
	written, err := WriteClusterSecret(ctx, db, "server.agents.signing_key", "enc:v1:rotated", "node:second")
	if err != nil || written.Version != 2 || written.ValueEnc != "enc:v1:rotated" {
		t.Fatalf("WriteClusterSecret() = %+v, %v", written, err)
	}
	if _, err := WriteClusterSecret(ctx, db, "server.security.encryption_key", "enc:v1:forbidden", "node:second"); err == nil {
		t.Fatal("WriteClusterSecret accepted the excluded encryption key")
	}
	version, err := DeleteClusterSecret(ctx, db, "server.token", "node:second")
	if err != nil || version != 3 {
		t.Fatalf("DeleteClusterSecret() = %d, %v", version, err)
	}
	snapshot, err = ReadClusterSecrets(ctx, db)
	if err != nil || snapshot.Version != 3 || len(snapshot.Entries) != 1 || snapshot.Entries[0].ValueEnc != "enc:v1:rotated" {
		t.Fatalf("final ReadClusterSecrets() = %+v, %v", snapshot, err)
	}
}

func TestWriteClusterSecretsPublishesAtOneVersion(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	db.driver = DriverPostgres
	ctx := context.Background()
	if err := ensureClusterSecretsSchema(ctx, db); err != nil {
		t.Fatalf("ensureClusterSecretsSchema: %v", err)
	}
	if _, err := InitializeClusterSecrets(ctx, db, map[string]string{"server.token": "enc:v1:token"}, "node:one"); err != nil {
		t.Fatalf("InitializeClusterSecrets: %v", err)
	}
	snapshot, err := WriteClusterSecrets(ctx, db, map[string]string{
		"pgp_pub":      "enc:v1:public",
		"pgp_priv_enc": "enc:v1:private",
	}, "node:two")
	if err != nil {
		t.Fatalf("WriteClusterSecrets: %v", err)
	}
	if snapshot.Version != 2 || len(snapshot.Entries) != 2 {
		t.Fatalf("WriteClusterSecrets() = %+v, want one revision containing both entries", snapshot)
	}
	for _, entry := range snapshot.Entries {
		if entry.Version != snapshot.Version || entry.UpdatedBy != "node:two" {
			t.Errorf("entry = %+v, want shared version and writer", entry)
		}
	}
	stored, err := ReadClusterSecrets(ctx, db)
	if err != nil || stored.Version != 2 || len(stored.Entries) != 3 {
		t.Fatalf("ReadClusterSecrets() = %+v, %v; want all rows at version 2", stored, err)
	}
	version, err := DeleteClusterSecrets(ctx, db, []string{"pgp_priv_enc", "pgp_pub"}, "node:two")
	if err != nil || version != 3 {
		t.Fatalf("DeleteClusterSecrets() = %d, %v; want version 3", version, err)
	}
	stored, err = ReadClusterSecrets(ctx, db)
	if err != nil || stored.Version != 3 || len(stored.Entries) != 1 || stored.Entries[0].Key != "server.token" {
		t.Fatalf("ReadClusterSecrets() after pair deletion = %+v, %v", stored, err)
	}
}

func TestUpdateClusterSecretsWritesAndRemovesAtOneVersion(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	db.driver = DriverPostgres
	ctx := context.Background()
	if err := ensureClusterSecretsSchema(ctx, db); err != nil {
		t.Fatalf("ensureClusterSecretsSchema: %v", err)
	}
	if _, err := InitializeClusterSecrets(ctx, db, map[string]string{
		"server.token": "enc:v1:token", "server.database.password": "enc:v1:old-password",
	}, "node:one"); err != nil {
		t.Fatalf("InitializeClusterSecrets: %v", err)
	}
	version, err := UpdateClusterSecrets(ctx, db, map[string]string{"server.token": "enc:v1:new-token"}, []string{"server.database.password"}, "node:two")
	if err != nil || version != 2 {
		t.Fatalf("UpdateClusterSecrets() = %d, %v; want version 2", version, err)
	}
	snapshot, err := ReadClusterSecrets(ctx, db)
	if err != nil || snapshot.Version != 2 || len(snapshot.Entries) != 1 || snapshot.Entries[0].Key != "server.token" || snapshot.Entries[0].ValueEnc != "enc:v1:new-token" || snapshot.Revisions["server.database.password"] != 2 {
		t.Fatalf("ReadClusterSecrets() = %+v, %v", snapshot, err)
	}
}

func TestClusterSecretRotationRollsBackWithAgentInstructions(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	db.driver = DriverPostgres
	if err := ensureClusterSecretsSchema(ctx, db); err != nil {
		t.Fatalf("ensureClusterSecretsSchema: %v", err)
	}
	if _, err := InitializeClusterSecrets(ctx, db, map[string]string{"server.agents.signing_key": "enc:v1:old"}, "node:one"); err != nil {
		t.Fatalf("InitializeClusterSecrets: %v", err)
	}
	if _, err := ExecContext(ctx, db, TimeoutWrite,
		`INSERT INTO agents (id, name, scope, token_id) VALUES (?, ?, 'admin', ?)`, "agent-1", "edge", 17); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	version, err := UpdateClusterSecretsWithAgentInstructions(ctx, db,
		map[string]string{"server.agents.signing_key": "enc:v1:new"}, nil, "node:two",
		[]AgentInstructionBatch{{AgentID: "agent-1", Build: []AgentInstructionBuilder{func(uint64) ([]byte, error) {
			return nil, errors.New("signing failed")
		}}}},
	)
	if err == nil {
		t.Fatal("rotation accepted a failed instruction signer")
	}
	snapshot, readErr := ReadClusterSecrets(ctx, db)
	if readErr != nil || version != 0 || snapshot.Version != 1 || len(snapshot.Entries) != 1 || snapshot.Entries[0].ValueEnc != "enc:v1:old" {
		t.Fatalf("failed rotation changed shared secret: version=%d snapshot=%+v readErr=%v", version, snapshot, readErr)
	}
	instructions, readErr := ReadAgentInstructions(ctx, db, "agent-1", 0)
	if readErr != nil || len(instructions) != 0 {
		t.Fatalf("failed rotation stored partial instructions: %q, %v", instructions, readErr)
	}
}

func TestClusterSecretRotationFactoryIsVersionCheckedAndAtomic(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	if err := EnsureServerSchema(ctx, db); err != nil {
		t.Fatalf("EnsureServerSchema: %v", err)
	}
	db.driver = DriverPostgres
	if err := ensureClusterSecretsSchema(ctx, db); err != nil {
		t.Fatalf("ensureClusterSecretsSchema: %v", err)
	}
	if _, err := InitializeClusterSecrets(ctx, db, map[string]string{"server.agents.signing_key": "enc:v1:old"}, "node:one"); err != nil {
		t.Fatalf("InitializeClusterSecrets: %v", err)
	}
	if _, err := ExecContext(ctx, db, TimeoutWrite,
		`INSERT INTO agents (id, name, scope, token_id) VALUES (?, ?, 'admin', ?)`, "agent-1", "edge", 17); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	factory := func(_ context.Context, _ *sql.Tx) ([]AgentInstructionBatch, error) {
		return []AgentInstructionBatch{{AgentID: "agent-1", Build: []AgentInstructionBuilder{func(uint64) ([]byte, error) {
			return nil, errors.New("signing failed")
		}}}}, nil
	}
	if version, err := UpdateClusterSecretsWithAgentInstructionFactoryAtVersion(ctx, db,
		map[string]string{"server.agents.signing_key": "enc:v1:new"}, "node:two", 1, factory); err == nil || version != 0 {
		t.Fatalf("failed factory rotation = %d, %v; want rollback", version, err)
	}
	snapshot, err := ReadClusterSecrets(ctx, db)
	if err != nil || snapshot.Version != 1 || len(snapshot.Entries) != 1 || snapshot.Entries[0].ValueEnc != "enc:v1:old" {
		t.Fatalf("failed factory rotation changed secret: snapshot=%+v err=%v", snapshot, err)
	}
	instructions, err := ReadAgentInstructions(ctx, db, "agent-1", 0)
	if err != nil || len(instructions) != 0 {
		t.Fatalf("failed factory rotation stored instructions: %q %v", instructions, err)
	}
	if version, err := UpdateClusterSecretsWithAgentInstructionFactoryAtVersion(ctx, db,
		map[string]string{"server.agents.signing_key": "enc:v1:stale"}, "node:two", 0, func(context.Context, *sql.Tx) ([]AgentInstructionBatch, error) {
			t.Fatal("stale rotation enumerated agents before checking the expected version")
			return nil, nil
		}); !errors.Is(err, ErrClusterSecretConflict) || version != 0 {
		t.Fatalf("stale rotation = %d, %v; want version conflict", version, err)
	}
}

func TestInitializeClusterSecretValuesDoesNotOverwritePublishedPair(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	db.driver = DriverPostgres
	ctx := context.Background()
	if err := ensureClusterSecretsSchema(ctx, db); err != nil {
		t.Fatalf("ensureClusterSecretsSchema: %v", err)
	}
	want := map[string]string{"pgp_pub": "enc:v1:public", "pgp_priv_enc": "enc:v1:private"}
	initialized, version, err := InitializeClusterSecretValues(ctx, db, want, "node:one")
	if err != nil || !initialized || version != 1 {
		t.Fatalf("first InitializeClusterSecretValues() = %t, %d, %v", initialized, version, err)
	}
	initialized, version, err = InitializeClusterSecretValues(ctx, db, map[string]string{
		"pgp_pub": "enc:v1:replacement", "pgp_priv_enc": "enc:v1:replacement",
	}, "node:two")
	if err != nil || initialized || version != 0 {
		t.Fatalf("repeat InitializeClusterSecretValues() = %t, %d, %v, want no replacement", initialized, version, err)
	}
	snapshot, err := ReadClusterSecrets(ctx, db)
	if err != nil || snapshot.Version != 1 || len(snapshot.Entries) != 2 || snapshot.Entries[0].ValueEnc != want["pgp_priv_enc"] || snapshot.Entries[1].ValueEnc != want["pgp_pub"] {
		t.Fatalf("ReadClusterSecrets() = %+v, %v, want original pair", snapshot, err)
	}
}

func TestClusterSecretsRequireRemoteDatabase(t *testing.T) {
	db := openTestDB(t)
	defer func() { _ = db.Close() }()
	if _, err := ReadClusterSecrets(context.Background(), db); err == nil {
		t.Fatal("ReadClusterSecrets accepted single-instance SQLite")
	}
	if _, err := WriteClusterSecret(context.Background(), db, "server.token", "enc:v1:value", "node:test"); err == nil {
		t.Fatal("WriteClusterSecret accepted single-instance SQLite")
	}
}
