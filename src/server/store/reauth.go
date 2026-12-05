package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/redxt/src/database"
)

// WebAuthnChallenge is one account- and credential-bound WebAuthn ceremony.
type WebAuthnChallenge struct {
	IDHash      string
	UserID      int64
	Binding     string
	Challenge   string
	RPID        string
	Origin      string
	SessionData string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// SaveReauthChallenge replaces prior reauthentication challenges for the
// same account and credential binding.
func (s *Store) SaveReauthChallenge(ctx context.Context, c WebAuthnChallenge) error {
	if c.IDHash == "" || c.UserID < 1 || c.Binding == "" || c.Challenge == "" || c.RPID == "" || c.Origin == "" || c.SessionData == "" || c.ExpiresAt.IsZero() || !c.ExpiresAt.After(c.CreatedAt) {
		return errors.New("store: invalid reauthentication challenge")
	}
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_challenges
			WHERE purpose = 'reauth' AND user_type = 'user' AND user_id = ? AND binding = ?`, c.UserID, c.Binding); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO webauthn_challenges
			(id, purpose, user_type, user_id, binding, challenge, rp_id, origin, session_data, expires_at)
			VALUES (?, 'reauth', 'user', ?, ?, ?, ?, ?, ?, ?)`, c.IDHash, c.UserID, c.Binding, c.Challenge,
			c.RPID, c.Origin, c.SessionData, c.ExpiresAt.UTC().Unix())
		return err
	})
}

// ConsumeReauthChallenge returns and deletes one challenge with an exact
// account, credential, and opaque-ID match.
func (s *Store) ConsumeReauthChallenge(ctx context.Context, userID int64, binding, idHash string, at time.Time) (WebAuthnChallenge, error) {
	if userID < 1 || binding == "" || idHash == "" {
		return WebAuthnChallenge{}, ErrNotFound
	}
	var challenge WebAuthnChallenge
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var expires int64
		if err := tx.QueryRowContext(ctx, `SELECT id, user_id, binding, challenge, rp_id, origin, session_data, expires_at
			FROM webauthn_challenges WHERE id = ? AND purpose = 'reauth' AND user_type = 'user'
			AND user_id = ? AND binding = ? AND used_at IS NULL AND expires_at > ?`,
			idHash, userID, binding, at.UTC().Unix()).Scan(&challenge.IDHash, &challenge.UserID, &challenge.Binding,
			&challenge.Challenge, &challenge.RPID, &challenge.Origin, &challenge.SessionData, &expires); err != nil {
			return notFound(err)
		}
		challenge.ExpiresAt = time.Unix(expires, 0).UTC()
		result, err := tx.ExecContext(ctx, `UPDATE webauthn_challenges SET used_at = ? WHERE id = ? AND purpose = 'reauth'
			AND user_type = 'user' AND user_id = ? AND binding = ? AND used_at IS NULL AND expires_at > ?`,
			at.UTC().Unix(), idHash, userID, binding, at.UTC().Unix())
		return affected(result, err)
	})
	if err != nil {
		return WebAuthnChallenge{}, err
	}
	return challenge, nil
}

// CreateReauthProof stores an opaque one-use proof for one account credential.
func (s *Store) CreateReauthProof(ctx context.Context, userID int64, binding string, at time.Time) (time.Time, error) {
	if userID < 1 || binding == "" {
		return time.Time{}, errors.New("store: invalid reauthentication proof binding")
	}
	at = at.UTC().Truncate(time.Second)
	expires := at.Add(15 * time.Minute)
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		return insertReauthProofTx(ctx, tx, userID, binding, at, expires)
	})
	if err != nil {
		return time.Time{}, err
	}
	return expires, nil
}

// CreateReauthProofWithRecoveryKey atomically consumes the recovery key and
// stores the resulting session-bound proof.
func (s *Store) CreateReauthProofWithRecoveryKey(ctx context.Context, userID int64, binding, key string, at time.Time) (time.Time, bool, error) {
	if userID < 1 || binding == "" {
		return time.Time{}, false, errors.New("store: invalid reauthentication proof binding")
	}
	at = at.UTC().Truncate(time.Second)
	expires := at.Add(15 * time.Minute)
	matched := false
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var err error
		matched, _, err = consumeRecoveryKeyTx(ctx, tx, "user", userID, key, at)
		if err != nil || !matched {
			return err
		}
		return insertReauthProofTx(ctx, tx, userID, binding, at, expires)
	})
	return expires, matched, err
}

func insertReauthProofTx(ctx context.Context, tx *sql.Tx, userID int64, binding string, at, expires time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM reauth_proofs WHERE expires_at <= ?`, at.Unix()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO reauth_proofs (id, user_id, binding, expires_at)
		VALUES (?, ?, ?, ?)`, uuid.NewString(), userID, binding, expires.Unix())
	return err
}

// ConsumeReauthProof atomically spends a fresh proof for the exact account
// and session or token binding.
func (s *Store) ConsumeReauthProof(ctx context.Context, userID int64, binding string, at time.Time) (bool, error) {
	if userID < 1 || binding == "" {
		return false, nil
	}
	consumed := false
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM reauth_proofs
			WHERE user_id = ? AND binding = ? AND used_at IS NULL AND expires_at > ?
			ORDER BY expires_at DESC LIMIT 1`, userID, binding, at.UTC().Unix()).Scan(&id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE reauth_proofs SET used_at = ?
			WHERE id = ? AND user_id = ? AND binding = ? AND used_at IS NULL AND expires_at > ?`,
			at.UTC().Unix(), id, userID, binding, at.UTC().Unix())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		consumed = count == 1
		return err
	})
	return consumed, err
}
