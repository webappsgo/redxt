package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	learnedOriginRetention = 30 * 24 * time.Hour
	learnedOriginLimit     = 1000
)

// LearnedOrigin is a recently observed trusted-proxy host and its scheme.
type LearnedOrigin struct {
	Host   string
	Scheme string
}

// WriteLearnedOrigin persists a normalized hostname reported by a trusted proxy.
func WriteLearnedOrigin(ctx context.Context, db *DB, rawHost, rawScheme string, now time.Time) error {
	if db == nil {
		return errors.New("database: learned origin: nil server database")
	}
	scheme := normalizeTrustedProxyScheme(rawScheme)
	if scheme == "" {
		return errors.New("database: learned origin scheme must be http or https")
	}
	host, normalizedScheme, ok := normalizeLegacyLearnedOrigin(scheme + "://" + strings.TrimSpace(rawHost))
	if !ok || normalizedScheme != scheme {
		return errors.New("database: learned origin host is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	ctx, cancel := withTimeout(ctx, TimeoutWrite)
	defer cancel()
	columns, err := legacyTOTPColumns(ctx, db, "learned_origins")
	if err != nil {
		return fmt.Errorf("database: inspect learned origins: %w", err)
	}
	legacy, timestamp := false, false
	for _, column := range columns {
		if strings.EqualFold(column.name, "origin") {
			legacy = true
		}
		if strings.EqualFold(column.name, "observed_at") {
			timestamp = strings.Contains(strings.ToUpper(column.typeName), "TIMESTAMP")
		}
	}
	if legacy {
		return writeLegacyLearnedOrigin(ctx, db, host, scheme, now, timestamp)
	}
	epoch := now.Unix()
	_, err = ExecContext(ctx, db, TimeoutWrite, `
		INSERT INTO learned_origins (host, scheme, first_seen, observed_at, source)
		VALUES (?, ?, ?, ?, 'trusted_proxy')
		ON CONFLICT (host) DO UPDATE SET
			scheme = excluded.scheme,
			observed_at = excluded.observed_at
		WHERE learned_origins.observed_at <= excluded.observed_at - 60
			OR learned_origins.scheme <> excluded.scheme`, host, scheme, epoch, epoch)
	if err != nil {
		return fmt.Errorf("database: write learned origin: %w", err)
	}
	return nil
}

func writeLegacyLearnedOrigin(ctx context.Context, db *DB, host, scheme string, now time.Time, timestamp bool) error {
	var stamp any = now.Unix()
	var cutoff any = now.Add(-time.Minute).Unix()
	if timestamp {
		stamp = now
		cutoff = now.Add(-time.Minute)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: begin legacy learned-origin write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `UPDATE learned_origins SET scheme = ?, observed_at = ?, source = 'trusted_proxy'
		WHERE host = ? AND (observed_at <= ? OR scheme <> ?)`, scheme, stamp, host, cutoff, scheme)
	if err != nil {
		return fmt.Errorf("database: update legacy learned origin: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("database: count legacy learned-origin updates: %w", err)
	}
	if changed == 0 {
		var first any = now.Unix()
		if timestamp {
			first = now
		}
		origin := scheme + "://" + host
		if _, err := tx.ExecContext(ctx, `INSERT INTO learned_origins
			(origin, host, scheme, first_seen, observed_at, source)
			VALUES (?, ?, ?, ?, ?, 'trusted_proxy')`, origin, host, scheme, first, stamp); err != nil {
			return fmt.Errorf("database: insert legacy learned origin: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("database: commit legacy learned-origin write: %w", err)
	}
	return nil
}

// ReadLearnedOriginEntries returns trusted-proxy hosts and schemes observed within retention.
func ReadLearnedOriginEntries(ctx context.Context, db *DB, now time.Time) ([]LearnedOrigin, error) {
	if db == nil {
		return nil, errors.New("database: learned origins: nil server database")
	}
	columns, err := legacyTOTPColumns(ctx, db, "learned_origins")
	if err != nil {
		return nil, fmt.Errorf("database: inspect learned origins: %w", err)
	}
	timestamp := false
	for _, column := range columns {
		if strings.EqualFold(column.name, "observed_at") {
			timestamp = strings.Contains(strings.ToUpper(column.typeName), "TIMESTAMP")
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := any(now.Add(-learnedOriginRetention).Unix())
	if timestamp {
		cutoff = now.Add(-learnedOriginRetention).UTC()
	}
	rows, cancel, err := QueryContext(ctx, db, TimeoutSimple,
		`SELECT host, scheme FROM learned_origins WHERE host IS NOT NULL AND host <> '' AND observed_at >= ? ORDER BY host`, cutoff)
	if err != nil {
		return nil, fmt.Errorf("database: read learned origins: %w", err)
	}
	defer func() { _ = rows.Close(); cancel() }()
	origins := make([]LearnedOrigin, 0)
	for rows.Next() {
		var origin LearnedOrigin
		if err := rows.Scan(&origin.Host, &origin.Scheme); err != nil {
			return nil, fmt.Errorf("database: scan learned origin: %w", err)
		}
		origins = append(origins, origin)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("database: read learned origins: %w", err)
	}
	return origins, nil
}

// ReadLearnedOrigins returns the trusted-proxy hosts observed within retention.
func ReadLearnedOrigins(ctx context.Context, db *DB, now time.Time) ([]string, error) {
	origins, err := ReadLearnedOriginEntries(ctx, db, now)
	if err != nil {
		return nil, err
	}
	hosts := make([]string, 0, len(origins))
	for _, origin := range origins {
		hosts = append(hosts, origin.Host)
	}
	return hosts, nil
}

// LearnedOriginsVersion returns the newest observed_at value this node reads.
func LearnedOriginsVersion(ctx context.Context, db *DB) (int, error) {
	if db == nil {
		return 0, errors.New("database: learned origins version: nil server database")
	}
	var value any
	err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&value)
	}, `SELECT MAX(observed_at) FROM learned_origins`)
	if err != nil {
		return 0, fmt.Errorf("database: read learned origins version: %w", err)
	}
	switch typed := value.(type) {
	case int64:
		return int(typed), nil
	case int32:
		return int(typed), nil
	case int:
		return typed, nil
	case float64:
		return int(typed), nil
	}
	observedAt := ScanTime(value)
	if observedAt.IsZero() {
		return 0, nil
	}
	return int(observedAt.Unix()), nil
}

// CleanupLearnedOrigins applies the PART 10 origin retention and row cap.
func CleanupLearnedOrigins(ctx context.Context, db *DB, now time.Time) error {
	if db == nil {
		return errors.New("database: learned origins cleanup: nil server database")
	}
	columns, err := legacyTOTPColumns(ctx, db, "learned_origins")
	if err != nil {
		return fmt.Errorf("database: inspect learned origins: %w", err)
	}
	legacy, timestamp := false, false
	for _, column := range columns {
		if strings.EqualFold(column.name, "origin") {
			legacy = true
		}
		if strings.EqualFold(column.name, "observed_at") {
			timestamp = strings.Contains(strings.ToUpper(column.typeName), "TIMESTAMP")
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := any(now.Add(-learnedOriginRetention).Unix())
	if timestamp {
		cutoff = now.Add(-learnedOriginRetention).UTC()
	}
	ctx, cancel := withTimeout(ctx, TimeoutWrite)
	defer cancel()
	if _, err := ExecContext(ctx, db, TimeoutWrite, `DELETE FROM learned_origins WHERE observed_at < ?`, cutoff); err != nil {
		return fmt.Errorf("database: expire learned origins: %w", err)
	}
	key := "host"
	if legacy {
		key = "origin"
	}
	query := `DELETE FROM learned_origins WHERE ` + key + ` IN (
		SELECT ` + key + ` FROM learned_origins ORDER BY observed_at DESC OFFSET 1000)`
	if db.Driver() == DriverSQLite || db.Driver() == DriverLibSQL {
		query = `DELETE FROM learned_origins WHERE ` + key + ` IN (
			SELECT ` + key + ` FROM learned_origins ORDER BY observed_at DESC LIMIT -1 OFFSET 1000)`
	}
	if _, err := ExecContext(ctx, db, TimeoutWrite, query); err != nil {
		return fmt.Errorf("database: cap learned origins: %w", err)
	}
	if _, err := ExecContext(ctx, db, TimeoutWrite, `DELETE FROM srv_trusted_proxy_scheme
		WHERE id = 1 AND NOT EXISTS (
			SELECT 1 FROM learned_origins WHERE host IS NOT NULL AND host <> '')`); err != nil {
		return fmt.Errorf("database: clear unassociated legacy proxy scheme: %w", err)
	}
	return nil
}

// latestLearnedOriginScheme reads the scheme from the newest persisted host.
func latestLearnedOriginScheme(ctx context.Context, db *DB) (string, error) {
	var scheme string
	err := QueryRowContext(ctx, db, TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&scheme)
	}, `SELECT scheme FROM learned_origins WHERE host IS NOT NULL AND host <> '' ORDER BY observed_at DESC LIMIT 1`)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("database: read latest learned-origin scheme: %w", err)
	}
	return normalizeTrustedProxyScheme(scheme), nil
}
