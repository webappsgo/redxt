package startup

import (
	"context"
	"database/sql"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// allowSensitiveAttempt persists accepted sensitive-action attempts so limits
// remain effective across process restarts.
func allowSensitiveAttempt(ctx context.Context, db *database.DB, actor, action string, limit int, now time.Time) (bool, error) {
	allowed := false
	cutoff := now.UTC().Add(-time.Hour)
	err := database.WithTransactionOpts(ctx, db, &sql.TxOptions{Isolation: sql.LevelSerializable}, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM security_sensitive_attempts WHERE attempted_at <= ?`, cutoff); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_sensitive_attempts WHERE actor = ? AND action = ? AND attempted_at > ?`, actor, action, cutoff).Scan(&count); err != nil {
			return err
		}
		if count >= limit {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO security_sensitive_attempts(actor, action, attempted_at) VALUES (?, ?, ?)`, actor, action, now.UTC()); err != nil {
			return err
		}
		allowed = true
		return nil
	})
	return allowed, err
}
