package middleware

import (
	"context"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

// CSRFSecrets returns the current token secret and its unexpired predecessor.
func CSRFSecrets(db *database.DB, now time.Time) []security.Secret {
	if db == nil {
		return nil
	}
	ctx := context.Background()
	value, version, _, err := database.GetSecret(ctx, db, security.SecretCSRF)
	if err != nil {
		return nil
	}
	current, err := security.DecodeSecret(security.SecretCSRF, value, version)
	if err != nil {
		return nil
	}
	secrets := []security.Secret{current}
	rows, cancel, err := database.QueryContext(ctx, db, database.TimeoutSimple,
		`SELECT value, version, expires_at FROM app_secrets WHERE name = ? AND version < ? AND expires_at IS NOT NULL ORDER BY version DESC`,
		security.SecretCSRF, version)
	if err != nil {
		return secrets
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var previousValue string
		var previousVersion int
		var expiry any
		if err := rows.Scan(&previousValue, &previousVersion, &expiry); err != nil {
			break
		}
		previous, err := security.DecodeSecret(security.SecretCSRF, previousValue, previousVersion)
		if err != nil {
			continue
		}
		previous.ExpiresAt = database.ScanTime(expiry)
		if !previous.ExpiresAt.IsZero() && now.Before(previous.ExpiresAt) {
			secrets = append(secrets, previous)
		}
	}
	return secrets
}
