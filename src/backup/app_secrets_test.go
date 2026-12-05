package backup

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

func TestAppSecretsExportRestoreRotation(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	source, err := sql.Open(database.DriverSQLite, filepath.Join(root, "source.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = source.Close() }()
	if _, err := source.Exec(`CREATE TABLE app_secrets (
		name TEXT NOT NULL, version INTEGER NOT NULL, value TEXT NOT NULL,
		created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP, revoked_for_node TEXT,
		PRIMARY KEY(name, version))`); err != nil {
		t.Fatal(err)
	}
	created := "2026-01-02 03:04:05"
	previousUntil := "2026-02-01 03:04:05"
	oldValue := base64.StdEncoding.EncodeToString([]byte("old-key"))
	newValue := base64.StdEncoding.EncodeToString([]byte("new-key"))
	for _, row := range []struct {
		version int
		value   string
		expires any
	}{{1, oldValue, previousUntil}, {2, newValue, nil}} {
		if _, err := source.Exec(`INSERT INTO app_secrets (name, version, value, created_at, expires_at)
			VALUES ('installation_secret', ?, ?, ?, ?)`, row.version, row.value, created, row.expires); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := source.Exec(`INSERT INTO app_secrets (name, version, value, created_at)
		VALUES ('setup_token_hash', 1, 'must-not-export', ?)`, created); err != nil {
		t.Fatal(err)
	}

	data, err := exportAppSecrets(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := validateAppSecrets(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("exported %d secret rows, want current, previous, and expiry", len(rows))
	}
	var archived []appSecretBackupRow
	if err := json.Unmarshal(data, &archived); err != nil {
		t.Fatal(err)
	}
	for _, row := range archived {
		if row.Name == "setup_token_hash" {
			t.Fatal("setup token hash was exported")
		}
	}

	target, err := database.OpenServer(config.Database{}, filepath.Join(root, "target"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	if err := restoreAppSecrets(ctx, target, data); err != nil {
		t.Fatal(err)
	}
	var restored int
	if err := target.QueryRow(`SELECT COUNT(*) FROM app_secrets WHERE name = 'installation_secret'`).Scan(&restored); err != nil {
		t.Fatal(err)
	}
	if restored != 2 {
		t.Fatalf("restored %d installation secret versions, want 2", restored)
	}
	var expires string
	if err := target.QueryRow(`SELECT expires_at FROM app_secrets WHERE name = 'installation_secret' AND version = 1`).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	parsed, err := time.Parse(time.RFC3339, expires)
	if err != nil {
		parsed, err = time.Parse(database.TimeLayout, expires)
	}
	if err != nil || !parsed.Equal(time.Date(2026, 2, 1, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("restored previous expiry %q, err %v", expires, err)
	}
}
