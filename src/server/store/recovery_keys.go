package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

func insertRecoveryKeysTx(ctx context.Context, tx *sql.Tx, userType string, userID int64, setID string, hashes []string, state string, at time.Time) error {
	if (userType != "admin" && userType != "user") || userID < 1 || setID == "" || len(hashes) != security.RecoveryKeyCount || (state != "pending_ack" && state != "active") {
		return errors.New("store: invalid recovery-key set")
	}
	seen := make(map[string]struct{}, len(hashes))
	for _, hash := range hashes {
		if hash == "" {
			return errors.New("store: empty recovery-key hash")
		}
		if _, exists := seen[hash]; exists {
			return errors.New("store: duplicate recovery-key hash")
		}
		seen[hash] = struct{}{}
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_keys
			(user_type, user_id, set_id, key_hash, state, created_at)
			VALUES (?, ?, ?, ?, ?, ?)`, userType, userID, setID, hash, state, at.UTC().Unix()); err != nil {
			return fmt.Errorf("store: insert recovery key: %w", err)
		}
	}
	return nil
}

func activateRecoveryKeySetTx(ctx context.Context, tx *sql.Tx, userType string, userID int64, setID string, at time.Time) error {
	result, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET state = 'active'
		WHERE user_type = ? AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`,
		userType, userID, setID)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != security.RecoveryKeyCount {
		return ErrNotFound
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM recovery_keys
		WHERE user_type = ? AND user_id = ? AND set_id <> ? AND state = 'active'`, userType, userID, setID)
	return err
}

func consumeRecoveryKeyTx(ctx context.Context, tx *sql.Tx, userType string, userID int64, submitted string, at time.Time) (bool, int, error) {
	if userID < 1 {
		return false, 0, nil
	}
	canonicalHash, valid := security.HashRecoveryKey(submitted)
	legacyHash := security.HashToken(strings.TrimSpace(submitted))
	if !valid && submitted == "" {
		return false, 0, nil
	}
	result, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET used_at = ?
		WHERE user_type = ? AND user_id = ? AND state = 'active' AND used_at IS NULL
		AND key_hash IN (?, ?)`, at.UTC().Unix(), userType, userID, canonicalHash, legacyHash)
	if err != nil {
		return false, 0, err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed == 0 {
		return false, 0, err
	}
	var remaining int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys
		WHERE user_type = ? AND user_id = ? AND state = 'active' AND used_at IS NULL`, userType, userID).Scan(&remaining); err != nil {
		return false, 0, err
	}
	return true, remaining, nil
}

func verifyRecoveryAck(stored, supplied string) bool {
	return stored != "" && subtle.ConstantTimeCompare([]byte(stored), []byte(supplied)) == 1
}

func recoverySetDigest(hashes []string) string {
	return security.HashToken(strings.Join(hashes, "\n"))
}

// ConsumeUserRecoveryKey atomically spends one active account key and returns
// the remaining count shared by every confirmed factor.
func (s *Store) ConsumeUserRecoveryKey(ctx context.Context, userID int64, submitted string, at time.Time) (bool, int, error) {
	var matched bool
	var remaining int
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var err error
		matched, remaining, err = consumeRecoveryKeyTx(ctx, tx, "user", userID, submitted, at)
		return err
	})
	return matched, remaining, err
}
