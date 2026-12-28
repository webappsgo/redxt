package database

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestRemoteRestoreSeedPreservesSecretsAndCopiesApplicationRows(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	serverPath := filepath.Join(root, ServerDBFile)
	usersPath := filepath.Join(root, UsersDBFile)
	server, err := sql.Open(DriverSQLite, serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.Exec(`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	users, err := sql.Open(DriverSQLite, usersPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := users.Exec(`CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := users.Exec(`INSERT INTO admins (id, username) VALUES (7, 'primary')`); err != nil {
		t.Fatal(err)
	}
	if err := users.Close(); err != nil {
		t.Fatal(err)
	}

	targetSQL, err := sql.Open(DriverSQLite, filepath.Join(root, "remote.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = targetSQL.Close() }()
	if _, err := targetSQL.Exec(`CREATE TABLE srv_app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := targetSQL.Exec(`INSERT INTO srv_app_secrets (name, value) VALUES ('live', 'keep')`); err != nil {
		t.Fatal(err)
	}
	if _, err := targetSQL.Exec(`CREATE TABLE usr_admins (id INTEGER PRIMARY KEY, username TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	target := &DB{DB: targetSQL, driver: DriverLibSQL, name: "server"}
	if hasData, err := RemoteApplicationData(ctx, target); err != nil || hasData {
		t.Fatalf("RemoteApplicationData before seed = (%v, %v), want (false, nil)", hasData, err)
	}
	if hasSecrets, err := RemoteAppSecretsPresent(ctx, target); err != nil || !hasSecrets {
		t.Fatalf("RemoteAppSecretsPresent before seed = (%v, %v), want (true, nil)", hasSecrets, err)
	}
	if _, err := targetSQL.Exec(`INSERT INTO usr_admins (id, username) VALUES (9, 'racing-node')`); err != nil {
		t.Fatal(err)
	}
	if err := SeedRemoteFromSQLite(ctx, target, serverPath, usersPath); !errors.Is(err, ErrRemoteRestoreTargetNotEmpty) {
		t.Fatalf("SeedRemoteFromSQLite after concurrent insert = %v, want ErrRemoteRestoreTargetNotEmpty", err)
	}
	var racedUser string
	if err := targetSQL.QueryRow(`SELECT username FROM usr_admins WHERE id = 9`).Scan(&racedUser); err != nil || racedUser != "racing-node" {
		t.Fatalf("concurrent application row = %q, %v; want preserved racing-node row", racedUser, err)
	}
	if _, err := targetSQL.Exec(`DELETE FROM usr_admins WHERE id = 9`); err != nil {
		t.Fatal(err)
	}
	if err := SeedRemoteFromSQLite(ctx, target, serverPath, usersPath); err != nil {
		t.Fatalf("SeedRemoteFromSQLite: %v", err)
	}
	var id int
	var username string
	if err := targetSQL.QueryRow(`SELECT id, username FROM usr_admins`).Scan(&id, &username); err != nil {
		t.Fatal(err)
	}
	if id != 7 || username != "primary" {
		t.Fatalf("seeded admin = (%d, %q), want (7, primary)", id, username)
	}
	var secret string
	if err := targetSQL.QueryRow(`SELECT value FROM srv_app_secrets WHERE name = 'live'`).Scan(&secret); err != nil || secret != "keep" {
		t.Fatalf("existing app secret = %q, %v; want keep", secret, err)
	}
	if hasData, err := RemoteApplicationData(ctx, target); err != nil || !hasData {
		t.Fatalf("RemoteApplicationData after seed = (%v, %v), want (true, nil)", hasData, err)
	}
}
