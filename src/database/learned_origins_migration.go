package database

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type legacyLearnedOrigin struct {
	origin string
	host   string
	scheme string
}

func migrateLegacyLearnedOrigins(ctx context.Context, db *DB) error {
	if db == nil {
		return fmt.Errorf("database: learned origins migration: nil server database")
	}
	columns, err := legacyTOTPColumns(ctx, db, "learned_origins")
	if err != nil {
		return fmt.Errorf("database: inspect learned origins schema: %w", err)
	}
	hasLegacyOrigin, hasHost := false, false
	for _, column := range columns {
		switch strings.ToLower(column.name) {
		case "origin":
			hasLegacyOrigin = true
		case "host":
			hasHost = true
		}
	}
	if !hasLegacyOrigin || !hasHost {
		return nil
	}

	ctx, cancel := withTimeout(ctx, TimeoutMigration)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("database: begin learned origins migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT origin FROM learned_origins WHERE host IS NULL OR host = ''`)
	if err != nil {
		return fmt.Errorf("database: read legacy learned origins: %w", err)
	}
	var origins []legacyLearnedOrigin
	for rows.Next() {
		var origin string
		if err := rows.Scan(&origin); err != nil {
			_ = rows.Close()
			return fmt.Errorf("database: scan legacy learned origin: %w", err)
		}
		if host, scheme, ok := normalizeLegacyLearnedOrigin(origin); ok {
			origins = append(origins, legacyLearnedOrigin{origin: origin, host: host, scheme: scheme})
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("database: read legacy learned origins: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("database: close legacy learned origins: %w", err)
	}
	for _, origin := range origins {
		if _, err := tx.ExecContext(ctx, `UPDATE learned_origins
			SET host = ?, scheme = ?, source = 'trusted_proxy' WHERE origin = ?`,
			origin.host, origin.scheme, origin.origin); err != nil {
			return fmt.Errorf("database: migrate legacy learned origin: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("database: commit learned origins migration: %w", err)
	}
	return nil
}

func normalizeLegacyLearnedOrigin(raw string) (string, string, bool) {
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
			isLetter := char >= 'a' && char <= 'z'
			isDigit := char >= '0' && char <= '9'
			if !isLetter && !isDigit && char != '-' {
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
		if (scheme == "http" && value == 80) || (scheme == "https" && value == 443) {
			port = ""
		}
	}
	if port != "" {
		host += ":" + port
	}
	return host, scheme, true
}
