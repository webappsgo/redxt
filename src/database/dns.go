package database

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SetDNSValidatedAt stores the last successful DNS-01 certificate issuance
// time. A zero value clears the status without deleting the app_secrets row.
func SetDNSValidatedAt(ctx context.Context, db *DB, validatedAt time.Time) error {
	if db == nil {
		return errors.New("database: DNS validation status requires an open database")
	}
	value := ""
	if !validatedAt.IsZero() {
		value = FormatTime(validatedAt)
	}
	return WithTransaction(ctx, db, func(tx *sql.Tx) error {
		var version int
		err := tx.QueryRowContext(ctx,
			`SELECT version FROM app_secrets WHERE name = ? ORDER BY version DESC LIMIT 1`,
			"dns_validated_at").Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = tx.ExecContext(ctx,
				`INSERT INTO app_secrets (name, version, value, created_at) VALUES (?, 1, ?, ?)`,
				"dns_validated_at", value, FormatTime(time.Now()))
			return err
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE app_secrets SET value = ?, created_at = ?, expires_at = NULL WHERE name = ? AND version = ?`,
			value, FormatTime(time.Now()), "dns_validated_at", version)
		return err
	})
}

// DNSValidatedAt returns the last successful DNS-01 certificate issuance
// time, or a zero time when credentials changed or no issuance succeeded.
func DNSValidatedAt(ctx context.Context, db *DB) (time.Time, error) {
	if db == nil {
		return time.Time{}, errors.New("database: DNS validation status requires an open database")
	}
	value, _, _, err := GetSecret(ctx, db, "dns_validated_at")
	if errors.Is(err, ErrSecretNotFound) || value == "" {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	parsed, err := time.Parse(TimeLayout, value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}
