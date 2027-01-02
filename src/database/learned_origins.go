package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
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
	host, normalizedScheme, ok := normalizeLearnedOrigin(scheme + "://" + strings.TrimSpace(rawHost))
	if !ok || normalizedScheme != scheme {
		return errors.New("database: learned origin host is invalid")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	ctx, cancel := withTimeout(ctx, TimeoutWrite)
	defer cancel()
	epoch := now.Unix()
	_, err := ExecContext(ctx, db, TimeoutWrite, `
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

// ReadLearnedOriginEntries returns trusted-proxy hosts and schemes observed within retention.
func ReadLearnedOriginEntries(ctx context.Context, db *DB, now time.Time) ([]LearnedOrigin, error) {
	if db == nil {
		return nil, errors.New("database: learned origins: nil server database")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-learnedOriginRetention).Unix()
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
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-learnedOriginRetention).Unix()
	ctx, cancel := withTimeout(ctx, TimeoutWrite)
	defer cancel()
	if _, err := ExecContext(ctx, db, TimeoutWrite, `DELETE FROM learned_origins WHERE observed_at < ?`, cutoff); err != nil {
		return fmt.Errorf("database: expire learned origins: %w", err)
	}
	query := `DELETE FROM learned_origins WHERE host IN (
		SELECT host FROM learned_origins ORDER BY observed_at DESC OFFSET 1000)`
	if db.Driver() == DriverSQLite || db.Driver() == DriverLibSQL {
		query = `DELETE FROM learned_origins WHERE host IN (
			SELECT host FROM learned_origins ORDER BY observed_at DESC LIMIT -1 OFFSET 1000)`
	}
	if _, err := ExecContext(ctx, db, TimeoutWrite, query); err != nil {
		return fmt.Errorf("database: cap learned origins: %w", err)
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
func normalizeLearnedOrigin(raw string) (string, string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return "", "", false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", "", false
		}
		for _, char := range label {
			valid := char == '-' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9'
			if !valid {
				return "", "", false
			}
		}
	}
	port := u.Port()
	if port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return "", "", false
		}
		if scheme == "http" && value == 80 || scheme == "https" && value == 443 {
			port = ""
		}
	}
	if port != "" {
		host += ":" + port
	}
	return host, scheme, true
}
