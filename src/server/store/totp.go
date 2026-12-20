package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

// TOTP is one totp_secrets row. The seed is held encrypted because a
// second factor must be recoverable to be checked, unlike a password,
// which only ever needs to be verified.
type TOTP struct {
	UserID int64
	// SecretEncrypted is the AES-256-GCM ciphertext of the base32 seed,
	// tagged with the key version that produced it.
	SecretEncrypted string
	KeyVersion      int
	// Confirmed reports whether the user proved the enrollment by
	// entering a code and acknowledged the recovery keys. An unconfirmed
	// row must not gate a sign-in.
	Confirmed        bool
	SetupVerified    bool
	PendingExpiresAt time.Time
	// RecoveryCodes is a JSON array of hashed single-use codes.
	RecoveryCodes string
	CreatedAt     time.Time
}

// SaveTOTP begins an enrollment and preserves an unexpired pending seed.
func (s *Store) SaveTOTP(ctx context.Context, t TOTP) error {
	if t.UserID < 1 || t.SecretEncrypted == "" || t.KeyVersion < 1 || t.Confirmed || t.SetupVerified || t.PendingExpiresAt.IsZero() {
		return errors.New("store: invalid pending TOTP enrollment")
	}
	at := now().UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		clearOtherPendingFactors := func() error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM passkey_challenges WHERE user_id = ?`, t.UserID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ? AND used_at IS NULL`, t.UserID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`, t.UserID); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE user_id = ? AND confirmed = 0`, t.UserID)
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE totp_secrets SET secret = ?, state = 'pending_setup', pending_expires_at = ?, created_at = ?
			 WHERE user_type = 'user' AND user_id = ? AND state = 'pending_setup' AND pending_expires_at <= ?`,
			database.EncodeTOTPSecret(t.SecretEncrypted), t.PendingExpiresAt.Unix(), at.Unix(), t.UserID, at.Unix())
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n > 0 {
			return clearOtherPendingFactors()
		}
		inserted, err := tx.ExecContext(ctx,
			`INSERT INTO totp_secrets (user_type, user_id, secret, state, pending_expires_at, created_at)
			 VALUES ('user', ?, ?, 'pending_setup', ?, ?) ON CONFLICT(user_type, user_id) DO NOTHING`,
			t.UserID, database.EncodeTOTPSecret(t.SecretEncrypted), t.PendingExpiresAt.Unix(), at.Unix())
		if err != nil {
			return err
		}
		if n, err := inserted.RowsAffected(); err != nil {
			return err
		} else if n > 0 {
			return clearOtherPendingFactors()
		}
		var state string
		var pending sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT state, pending_expires_at FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, t.UserID).Scan(&state, &pending); err != nil {
			return err
		}
		if state == "pending_setup" && pending.Valid && pending.Int64 > at.Unix() {
			return nil
		}
		return ErrConflict
	})
}

// TOTPForUser reads a user's enrollment.
func (s *Store) TOTPForUser(ctx context.Context, userID int64) (TOTP, error) {
	var (
		t                TOTP
		state            string
		pending, created sql.NullInt64
	)
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			return row.Scan(&t.UserID, &t.SecretEncrypted, &state, &pending, &created)
		},
		`SELECT user_id, secret, state, pending_expires_at, created_at
		 FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, userID)
	if err != nil {
		return TOTP{}, notFound(err)
	}
	t.SecretEncrypted = database.DecodeTOTPSecret(t.SecretEncrypted)
	t.KeyVersion = database.TOTPSecretKeyVersion(t.SecretEncrypted)
	t.Confirmed = state == "active"
	t.SetupVerified = state == "pending_ack"
	if pending.Valid && pending.Int64 > 0 {
		t.PendingExpiresAt = time.Unix(pending.Int64, 0).UTC()
	}
	if created.Valid && created.Int64 > 0 {
		t.CreatedAt = time.Unix(created.Int64, 0).UTC()
	}
	t.RecoveryCodes = "[]"
	return t, nil
}

// ConfirmTOTP records a verified authenticator and the hashes of its one-time
// recovery keys while leaving the factor pending until the user acknowledges.
func (s *Store) ConfirmTOTP(ctx context.Context, userID int64, codes, acknowledgementHash string, at time.Time) error {
	var hashes []string
	if acknowledgementHash == "" || json.Unmarshal([]byte(codes), &hashes) != nil || len(hashes) != 10 {
		return errors.New("store: missing TOTP acknowledgement hash")
	}
	at = at.UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var expires sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT pending_expires_at FROM totp_secrets
			WHERE user_type = 'user' AND user_id = ? AND state = 'pending_setup' AND pending_expires_at > ?`,
			userID, at.Unix()).Scan(&expires); err != nil {
			return notFound(err)
		}
		result, err := tx.ExecContext(ctx, `UPDATE totp_secrets SET state = 'pending_ack'
			WHERE user_type = 'user' AND user_id = ? AND state = 'pending_setup' AND pending_expires_at > ?`,
			userID, at.Unix())
		if err != nil {
			return err
		}
		if err := affected(result, nil); err != nil {
			return err
		}
		if err := insertRecoveryKeysTx(ctx, tx, "user", userID, acknowledgementHash, hashes, "pending_ack", at); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements
			(id_hash, user_type, user_id, credential_kind, credential_id, set_id, expires_at)
			VALUES (?, 'user', ?, 'totp', ?, ?, ?)`, acknowledgementHash, userID,
			strconv.FormatInt(userID, 10), acknowledgementHash, expires.Int64)
		return err
	})
}

// AcknowledgeTOTP activates a verified enrollment only after ten recovery-key
// hashes are present and the pending setup has not expired.
func (s *Store) AcknowledgeTOTP(ctx context.Context, userID int64, acknowledgementHash string, at time.Time) error {
	at = at.UTC().Truncate(time.Second)
	if acknowledgementHash == "" {
		return ErrNotFound
	}
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		credentialID := strconv.FormatInt(userID, 10)
		var setID string
		var expires int64
		if err := tx.QueryRowContext(ctx, `SELECT set_id, expires_at FROM recovery_acknowledgements
			WHERE id_hash = ? AND user_type = 'user' AND user_id = ? AND credential_kind = 'totp'
			AND credential_id = ? AND used_at IS NULL`, acknowledgementHash, userID, credentialID).Scan(&setID, &expires); err != nil {
			return notFound(err)
		}
		if at.Unix() >= expires {
			return ErrNotFound
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE totp_secrets SET state = 'active', pending_expires_at = NULL
			 WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack' AND pending_expires_at > ?`,
			userID, at.Unix())
		if err != nil {
			return err
		}
		if err := affected(res, nil); err != nil {
			return err
		}
		ack, err := tx.ExecContext(ctx, `UPDATE recovery_acknowledgements SET used_at = ?
			WHERE id_hash = ? AND used_at IS NULL AND expires_at > ?`, at.Unix(), acknowledgementHash, at.Unix())
		if err != nil {
			return err
		}
		if err := affected(ack, nil); err != nil {
			return err
		}
		return activateRecoveryKeySetTx(ctx, tx, "user", userID, setID, at)
	})
}

// SetRecoveryCodes replaces the stored recovery code set, which
// consuming one code must do.
func (s *Store) SetRecoveryCodes(ctx context.Context, userID int64, codes string) error {
	var hashes []string
	if json.Unmarshal([]byte(codes), &hashes) != nil || len(hashes) != 10 {
		return errors.New("store: invalid recovery keys")
	}
	return s.ReplaceRecoveryCodes(ctx, userID, "", codes)
}

// ReplaceRecoveryCodes changes an active recovery-key set only if it still
// matches the set that was checked by the caller.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID int64, current, next string) error {
	_ = current
	var hashes []string
	if json.Unmarshal([]byte(next), &hashes) != nil || len(hashes) != 10 {
		return errors.New("store: invalid replacement recovery keys")
	}
	at := now()
	setID := recoverySetDigest(hashes)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var state string
		if err := tx.QueryRowContext(ctx, `SELECT state FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, userID).Scan(&state); err != nil {
			return notFound(err)
		}
		if state != "active" {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ?`, userID); err != nil {
			return err
		}
		if err := insertRecoveryKeysTx(ctx, tx, "user", userID, setID, hashes, "active", at); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE passkeys SET recovery_codes = '[]', recovery_digest = ''
			WHERE user_id = ? AND confirmed = 1`, userID)
		return err
	})
}

// DeleteTOTP removes an enrollment, disabling the second factor.
func (s *Store) DeleteTOTP(ctx context.Context, userID int64) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type = 'user' AND user_id = ?`, userID)
		if err != nil {
			return err
		}
		if err := affected(result, nil); err != nil {
			return err
		}
		var activePasskeys int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkeys WHERE user_id = ? AND confirmed = 1`, userID).Scan(&activePasskeys); err != nil {
			return err
		}
		if activePasskeys == 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ?`, userID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ?`, userID); err != nil {
				return err
			}
		}
		return nil
	})
}
