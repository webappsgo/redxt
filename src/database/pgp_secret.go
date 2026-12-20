package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	PGPPublicSecretName  = "pgp_pub"
	PGPPrivateSecretName = "pgp_priv_enc"
)

// PGPSecretPair is one atomic app_secrets revision. An empty pair is a
// tombstone indicating that the cluster keypair was deliberately removed.
type PGPSecretPair struct {
	Public           string
	PrivateEncrypted string
	Version          int
	Found            bool
}

// ReadPGPSecretPair reads the two PGP values and rejects mixed revisions.
func ReadPGPSecretPair(ctx context.Context, db *DB) (PGPSecretPair, error) {
	public, publicVersion, _, publicErr := GetSecret(ctx, db, PGPPublicSecretName)
	private, privateVersion, _, privateErr := GetSecret(ctx, db, PGPPrivateSecretName)
	publicMissing := errors.Is(publicErr, ErrSecretNotFound)
	privateMissing := errors.Is(privateErr, ErrSecretNotFound)
	if publicMissing && privateMissing {
		return PGPSecretPair{}, nil
	}
	if publicErr != nil && !publicMissing {
		return PGPSecretPair{}, publicErr
	}
	if privateErr != nil && !privateMissing {
		return PGPSecretPair{}, privateErr
	}
	if publicMissing || privateMissing || publicVersion != privateVersion {
		return PGPSecretPair{}, errors.New("database: PGP secret pair is incomplete or has mixed versions")
	}
	return PGPSecretPair{Public: public, PrivateEncrypted: private, Version: publicVersion, Found: true}, nil
}

// InitializePGPSecretPair stores a local keypair only when the cluster has no
// PGP rows. Existing rows are never replaced by a node's local files.
func InitializePGPSecretPair(ctx context.Context, db *DB, public, privateEncrypted string) (bool, int, error) {
	if db == nil || public == "" || privateEncrypted == "" {
		return false, 0, errors.New("database: invalid initial PGP secret pair")
	}
	version := 0
	initialized := false
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		var publicVersion, privateVersion sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT MAX(version) FROM app_secrets WHERE name = ?`, PGPPublicSecretName).Scan(&publicVersion); err != nil {
			return fmt.Errorf("database: read initial PGP public key version: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT MAX(version) FROM app_secrets WHERE name = ?`, PGPPrivateSecretName).Scan(&privateVersion); err != nil {
			return fmt.Errorf("database: read initial PGP private key version: %w", err)
		}
		if publicVersion.Valid || privateVersion.Valid {
			if !publicVersion.Valid || !privateVersion.Valid || publicVersion.Int64 != privateVersion.Int64 {
				return errors.New("database: PGP secret pair is incomplete or has mixed versions")
			}
			version = int(publicVersion.Int64)
			return nil
		}
		version = 1
		initialized = true
		now := FormatTime(time.Now())
		for _, item := range []struct{ name, value string }{
			{name: PGPPublicSecretName, value: public},
			{name: PGPPrivateSecretName, value: privateEncrypted},
		} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets (name, version, value, created_at) VALUES (?, ?, ?, ?)`, item.name, version, item.value, now); err != nil {
				return fmt.Errorf("database: initialize PGP secret %s: %w", item.name, err)
			}
		}
		return nil
	})
	if err != nil {
		return false, 0, err
	}
	return initialized, version, nil
}

// WritePGPSecretPair appends both PGP values at the same app_secrets version.
// Passing two empty values appends a tombstone without deleting audit history.
func WritePGPSecretPair(ctx context.Context, db *DB, public, privateEncrypted string) (int, error) {
	if db == nil || (public == "") != (privateEncrypted == "") {
		return 0, errors.New("database: invalid PGP secret pair")
	}
	version := 0
	now := time.Now()
	err := WithTransaction(ctx, db, func(tx *sql.Tx) error {
		var publicVersion, privateVersion sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT MAX(version) FROM app_secrets WHERE name = ?`, PGPPublicSecretName).Scan(&publicVersion); err != nil {
			return fmt.Errorf("database: read PGP public key version: %w", err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT MAX(version) FROM app_secrets WHERE name = ?`, PGPPrivateSecretName).Scan(&privateVersion); err != nil {
			return fmt.Errorf("database: read PGP private key version: %w", err)
		}
		if publicVersion.Valid != privateVersion.Valid || publicVersion.Valid && publicVersion.Int64 != privateVersion.Int64 {
			return errors.New("database: PGP secret pair has mixed versions")
		}
		if publicVersion.Valid {
			version = int(publicVersion.Int64) + 1
			if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET expires_at = ? WHERE name IN (?, ?) AND version = ?`, FormatTime(now), PGPPublicSecretName, PGPPrivateSecretName, version-1); err != nil {
				return fmt.Errorf("database: expire previous PGP keypair version: %w", err)
			}
		} else {
			version = 1
		}
		for _, item := range []struct{ name, value string }{
			{name: PGPPublicSecretName, value: public},
			{name: PGPPrivateSecretName, value: privateEncrypted},
		} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets (name, version, value, created_at) VALUES (?, ?, ?, ?)`, item.name, version, item.value, FormatTime(now)); err != nil {
				return fmt.Errorf("database: write PGP secret %s: %w", item.name, err)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return version, nil
}
