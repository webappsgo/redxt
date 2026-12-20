package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ReadTrustedProxyScheme returns the most recently persisted trusted-proxy
// scheme, or an empty string before a proxy has reported one.
func ReadTrustedProxyScheme(ctx context.Context, db *DB) (string, error) {
	if db == nil {
		return "", errors.New("database: trusted proxy scheme: database is nil")
	}
	scheme, err := latestLearnedOriginScheme(ctx, db)
	if err != nil {
		return "", err
	}
	if scheme != "" {
		return scheme, nil
	}
	var legacyScheme string
	err = QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&legacyScheme)
	}, `SELECT scheme FROM srv_trusted_proxy_scheme WHERE id = 1`)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("database: read trusted proxy scheme: %w", err)
	}
	return normalizeTrustedProxyScheme(legacyScheme), nil
}

// WriteTrustedProxyScheme stores a trusted proxy's latest valid scheme.
func WriteTrustedProxyScheme(ctx context.Context, db *DB, scheme string) error {
	if db == nil {
		return errors.New("database: trusted proxy scheme: database is nil")
	}
	scheme = normalizeTrustedProxyScheme(scheme)
	if scheme == "" {
		return errors.New("database: trusted proxy scheme must be http or https")
	}
	if _, err := ExecContext(ctx, db, TimeoutWrite, `
		INSERT INTO srv_trusted_proxy_scheme (id, scheme, observed_at)
		VALUES (1, ?, CURRENT_TIMESTAMP)
		ON CONFLICT (id) DO UPDATE SET
			scheme = excluded.scheme,
			observed_at = CURRENT_TIMESTAMP`, scheme); err != nil {
		return fmt.Errorf("database: write trusted proxy scheme: %w", err)
	}
	return nil
}

func normalizeTrustedProxyScheme(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http":
		return "http"
	case "https":
		return "https"
	default:
		return ""
	}
}
