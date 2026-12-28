package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

// CreatePendingUserActivation creates the user, personal organization, and
// activation credential together so no partial account can be left behind.
func (s *Store) CreatePendingUserActivation(ctx context.Context, account model.User, tokenHash string, createdAt, expiresAt time.Time) (model.User, error) {
	var id int64
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		ts := database.FormatTime(createdAt)
		res, err := tx.ExecContext(ctx,
			`INSERT INTO users (username, email, password_hash, display_name, role,
				visibility, org_visibility, status, account_status, password_changed_at,
				created_at, updated_at)
			 VALUES (?, ?, '', ?, ?, 'private', 1, 'active', 'pending_activation', NULL, ?, ?)`,
			account.Username, account.Email, account.Username, account.Role, ts, ts)
		if err != nil {
			if isUniqueViolation(err) {
				return ErrConflict
			}
			return err
		}
		id, err = res.LastInsertId()
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO organizations (slug, name, visibility, personal, owner_id, status, created_at, updated_at)
			 VALUES (?, ?, 'private', 1, ?, 'active', ?, ?)`, account.Username, account.Username, id, ts, ts)
		if err != nil {
			return err
		}
		var orgID int64
		if err = tx.QueryRowContext(ctx, `SELECT id FROM organizations WHERE slug = ?`, account.Username).Scan(&orgID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx,
			`INSERT INTO organization_members (org_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)`,
			orgID, id, ts); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO user_activations (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`,
			tokenHash, id, ts, database.FormatTime(expiresAt))
		return err
	})
	if err != nil {
		return model.User{}, err
	}
	return s.UserByID(ctx, id)
}

// CreateUserActivation stores only the token digest and its fixed validity window.
func (s *Store) CreateUserActivation(ctx context.Context, userID int64, tokenHash string, createdAt, expiresAt time.Time) error {
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO user_activations (token_hash, user_id, created_at, expires_at)
		 VALUES (?, ?, ?, ?)`, tokenHash, userID, database.FormatTime(createdAt), database.FormatTime(expiresAt))
	return err
}

// UserActivationValid checks an activation without consuming its credential.
func (s *Store) UserActivationValid(ctx context.Context, tokenHash string, at time.Time) (bool, error) {
	var valid int
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&valid)
	}, `SELECT COUNT(*) FROM user_activations a JOIN users u ON u.id = a.user_id
		WHERE a.token_hash = ? AND a.used_at IS NULL AND a.expires_at > ?
		AND u.account_status = 'pending_activation'`, tokenHash, database.FormatTime(at))
	return valid == 1, err
}

// ActivateUser consumes one unexpired activation and sets its password atomically.
func (s *Store) ActivateUser(ctx context.Context, tokenHash, passwordHash string, activatedAt time.Time) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE users SET password_hash = ?, email_verified = 1, account_status = 'active', password_changed_at = ?, updated_at = ?
			 WHERE id = (SELECT user_id FROM user_activations
			   WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?)
			 AND account_status = 'pending_activation'`,
			passwordHash, database.FormatTime(activatedAt), database.FormatTime(activatedAt),
			tokenHash, database.FormatTime(activatedAt))
		if err != nil {
			return err
		}
		changed, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrProofRequired
		}
		res, err = tx.ExecContext(ctx,
			`UPDATE user_activations SET used_at = ? WHERE token_hash = ? AND used_at IS NULL`,
			database.FormatTime(activatedAt), tokenHash)
		if err != nil {
			return err
		}
		changed, err = res.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrProofRequired
		}
		return nil
	})
}
