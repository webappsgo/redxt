package database

import (
	"context"
	"errors"
	"strings"
)

// ReadTrustedProxyScheme returns the most recently persisted trusted-proxy
// scheme, or an empty string before a proxy has reported one.
func ReadTrustedProxyScheme(ctx context.Context, db *DB) (string, error) {
	if db == nil {
		return "", errors.New("database: trusted proxy scheme: database is nil")
	}
	return latestLearnedOriginScheme(ctx, db)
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
