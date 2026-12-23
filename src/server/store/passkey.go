package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

// Passkey is a user's public WebAuthn credential and its display metadata.
type Passkey struct {
	ID             int64
	UserID         int64
	CredentialID   string
	PublicKey      string
	SignCount      uint32
	Name           string
	Transports     []string
	Confirmed      bool
	SetupVerified  bool
	PendingExpires time.Time
	AckHash        string
	RecoveryDigest string
	RecoveryCodes  string
	CreatedAt      time.Time
	LastUsedAt     time.Time
}

// PasskeyChallenge binds a browser ceremony to one user, origin, and RP ID.
// Its opaque browser ID is hashed and separately encrypted for enrollment
// retries; WebAuthn options are public ceremony data.
type PasskeyChallenge struct {
	UserID               int64
	ChallengeIDHash      string
	ChallengeIDEncrypted string
	OptionsJSON          string
	Challenge            string
	Origin               string
	RPID                 string
	Name                 string
	CreatedAt            time.Time
	ExpiresAt            time.Time
}

// PasskeyLoginChallenge binds a WebAuthn assertion to one user and one
// pending password login without sharing registration ceremony state.
type PasskeyLoginChallenge struct {
	ChallengeIDHash  string
	PartialTokenHash string
	UserID           int64
	SessionData      string
	Origin           string
	RPID             string
	CreatedAt        time.Time
	ExpiresAt        time.Time
}

// SavePasskeyLoginChallenge replaces the assertion challenge bound to one
// pending login. Only digests of the browser-visible identifiers are stored.
func (s *Store) SavePasskeyLoginChallenge(ctx context.Context, c PasskeyLoginChallenge) error {
	if c.ChallengeIDHash == "" || c.PartialTokenHash == "" || c.UserID < 1 || c.SessionData == "" || c.Origin == "" || c.RPID == "" || c.ExpiresAt.IsZero() || !c.ExpiresAt.After(c.CreatedAt) {
		return errors.New("store: invalid passkey login challenge")
	}
	c.CreatedAt = c.CreatedAt.UTC().Truncate(time.Second)
	c.ExpiresAt = c.ExpiresAt.UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM passkey_login_challenges WHERE partial_token_hash = ?`, c.PartialTokenHash); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO passkey_login_challenges (challenge_id_hash, partial_token_hash, user_id,
			 session_data, origin, rp_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ChallengeIDHash, c.PartialTokenHash, c.UserID, c.SessionData, c.Origin, c.RPID,
			database.FormatTime(c.CreatedAt), database.FormatTime(c.ExpiresAt))
		return err
	})
}

// ConsumePasskeyLoginChallenge atomically returns one live challenge only
// when both its opaque ID and partial-session binding match.
func (s *Store) ConsumePasskeyLoginChallenge(ctx context.Context, partialHash, challengeHash string, at time.Time) (PasskeyLoginChallenge, error) {
	if partialHash == "" || challengeHash == "" {
		return PasskeyLoginChallenge{}, ErrNotFound
	}
	at = at.UTC().Truncate(time.Second)
	var challenge PasskeyLoginChallenge
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var created, expires any
		if err := tx.QueryRowContext(ctx,
			`SELECT challenge_id_hash, partial_token_hash, user_id, session_data, origin, rp_id, created_at, expires_at
			 FROM passkey_login_challenges WHERE partial_token_hash = ? AND challenge_id_hash = ? AND expires_at > ?`,
			partialHash, challengeHash, database.FormatTime(at)).Scan(
			&challenge.ChallengeIDHash, &challenge.PartialTokenHash, &challenge.UserID,
			&challenge.SessionData, &challenge.Origin, &challenge.RPID, &created, &expires); err != nil {
			return notFound(err)
		}
		challenge.CreatedAt = database.ScanTime(created)
		challenge.ExpiresAt = database.ScanTime(expires)
		result, err := tx.ExecContext(ctx,
			`DELETE FROM passkey_login_challenges WHERE partial_token_hash = ? AND challenge_id_hash = ? AND expires_at > ?`,
			partialHash, challengeHash, database.FormatTime(at))
		if err != nil {
			return err
		}
		return affected(result, nil)
	})
	if err != nil {
		return PasskeyLoginChallenge{}, err
	}
	return challenge, nil
}

// UpdateUserPasskeyUsage stores the authenticator counter only if the
// credential still has the counter that was verified by the caller.
func (s *Store) UpdateUserPasskeyUsage(ctx context.Context, userID, passkeyID int64, previousCount, nextCount uint32, at time.Time) error {
	if userID < 1 || passkeyID < 1 {
		return ErrNotFound
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE passkeys SET sign_count = ?, last_used_at = ?
		 WHERE id = ? AND user_id = ? AND confirmed = 1 AND sign_count = ?`,
		nextCount, database.FormatTime(at.UTC()), passkeyID, userID, previousCount)
	return affected(result, err)
}

// SavePasskeyChallenge preserves an unexpired ceremony for the same origin.
func (s *Store) SavePasskeyChallenge(ctx context.Context, c PasskeyChallenge) (PasskeyChallenge, error) {
	if c.UserID < 1 || c.ChallengeIDHash == "" || c.ChallengeIDEncrypted == "" || c.OptionsJSON == "" || c.Challenge == "" || c.Origin == "" || c.RPID == "" || c.ExpiresAt.IsZero() || !c.ExpiresAt.After(c.CreatedAt) {
		return PasskeyChallenge{}, errors.New("store: invalid passkey challenge")
	}
	c.CreatedAt = c.CreatedAt.UTC().Truncate(time.Second)
	c.ExpiresAt = c.ExpiresAt.UTC().Truncate(time.Second)
	var saved PasskeyChallenge
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO passkey_challenges
			(user_id, challenge_id_hash, challenge_id_encrypted, options_json, challenge, origin, rp_id, name, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(user_id) DO UPDATE SET challenge_id_hash = excluded.challenge_id_hash,
			challenge_id_encrypted = excluded.challenge_id_encrypted, options_json = excluded.options_json,
			challenge = excluded.challenge, origin = excluded.origin, rp_id = excluded.rp_id, name = excluded.name,
			created_at = excluded.created_at, expires_at = excluded.expires_at
			WHERE passkey_challenges.expires_at <= ?
			OR passkey_challenges.origin != excluded.origin
			OR passkey_challenges.rp_id != excluded.rp_id
			OR passkey_challenges.challenge_id_encrypted = ''
			OR passkey_challenges.options_json = ''`, c.UserID, c.ChallengeIDHash,
			c.ChallengeIDEncrypted, c.OptionsJSON, c.Challenge, c.Origin, c.RPID, c.Name,
			database.FormatTime(c.CreatedAt), database.FormatTime(c.ExpiresAt), database.FormatTime(c.CreatedAt))
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE user_id = ? AND confirmed = 0`, c.UserID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'pending_setup'`, c.UserID); err != nil {
				return err
			}
		}
		var created, expires any
		if err := tx.QueryRowContext(ctx, `SELECT user_id, challenge_id_hash, challenge_id_encrypted, options_json,
			challenge, origin, rp_id, name, created_at, expires_at FROM passkey_challenges WHERE user_id = ?`, c.UserID).Scan(
			&saved.UserID, &saved.ChallengeIDHash, &saved.ChallengeIDEncrypted, &saved.OptionsJSON,
			&saved.Challenge, &saved.Origin, &saved.RPID, &saved.Name, &created, &expires); err != nil {
			return err
		}
		saved.CreatedAt, saved.ExpiresAt = database.ScanTime(created), database.ScanTime(expires)
		return nil
	})
	return saved, err
}

// ConsumePasskeyChallenge returns and deletes a challenge only while it is
// live. The delete and lookup share a transaction so concurrent submissions
// cannot both complete the same ceremony.
func (s *Store) ConsumePasskeyChallenge(ctx context.Context, userID int64, idHash string, at time.Time) (PasskeyChallenge, error) {
	if userID < 1 || idHash == "" {
		return PasskeyChallenge{}, ErrNotFound
	}
	at = at.UTC().Truncate(time.Second)
	var challenge PasskeyChallenge
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var created, expires any
		err := tx.QueryRowContext(ctx,
			`SELECT user_id, challenge_id_hash, challenge, origin, rp_id, name, created_at, expires_at
			 FROM passkey_challenges WHERE user_id = ? AND challenge_id_hash = ? AND expires_at > ?`,
			userID, idHash, database.FormatTime(at)).Scan(
			&challenge.UserID, &challenge.ChallengeIDHash, &challenge.Challenge,
			&challenge.Origin, &challenge.RPID, &challenge.Name, &created, &expires)
		if err != nil {
			return notFound(err)
		}
		challenge.CreatedAt = database.ScanTime(created)
		challenge.ExpiresAt = database.ScanTime(expires)
		res, err := tx.ExecContext(ctx,
			`DELETE FROM passkey_challenges WHERE user_id = ? AND challenge_id_hash = ? AND expires_at > ?`,
			userID, idHash, database.FormatTime(at))
		if err != nil {
			return err
		}
		return affected(res, nil)
	})
	if err != nil {
		return PasskeyChallenge{}, err
	}
	return challenge, nil
}

// UserPasskeys returns active credentials owned by userID.
func (s *Store) UserPasskeys(ctx context.Context, userID int64) (result []Passkey, retErr error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, credential_id, public_key, sign_count, name, transports,
			confirmed, setup_verified, pending_expires_at, acknowledgement_hash, created_at, last_used_at
			, recovery_digest, recovery_codes
		 FROM passkeys WHERE user_id = ? AND confirmed = 1 ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); retErr == nil && err != nil {
			retErr = err
		}
	}()

	for rows.Next() {
		var key Passkey
		var transportJSON string
		var confirmed, verified int
		var pending, created, used any
		if err := rows.Scan(&key.ID, &key.UserID, &key.CredentialID, &key.PublicKey,
			&key.SignCount, &key.Name, &transportJSON, &confirmed, &verified,
			&pending, &key.AckHash, &created, &used, &key.RecoveryDigest, &key.RecoveryCodes); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(transportJSON), &key.Transports); err != nil {
			return nil, err
		}
		key.Confirmed = confirmed != 0
		key.SetupVerified = verified != 0
		key.PendingExpires = database.ScanTime(pending)
		key.CreatedAt = database.ScanTime(created)
		key.LastUsedAt = database.ScanTime(used)
		result = append(result, key)
	}
	return result, rows.Err()
}

// UserPasskeysPage returns a bounded page of confirmed passkeys and their total.
func (s *Store) UserPasskeysPage(ctx context.Context, userID int64, limit, offset int) ([]Passkey, int, error) {
	if userID <= 0 || limit < 1 || offset < 0 {
		return nil, 0, ErrNotFound
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM passkeys WHERE user_id = ? AND confirmed = 1`, userID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT id, user_id, credential_id, public_key, sign_count, name, transports,
			confirmed, setup_verified, pending_expires_at, acknowledgement_hash, created_at, last_used_at,
			recovery_digest, recovery_codes
		 FROM passkeys WHERE user_id = ? AND confirmed = 1 ORDER BY created_at, id LIMIT ? OFFSET ?`, userID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	result := make([]Passkey, 0, limit)
	for rows.Next() {
		var key Passkey
		var transportJSON string
		var confirmed, verified int
		var pending, created, used any
		if err := rows.Scan(&key.ID, &key.UserID, &key.CredentialID, &key.PublicKey,
			&key.SignCount, &key.Name, &transportJSON, &confirmed, &verified,
			&pending, &key.AckHash, &created, &used, &key.RecoveryDigest, &key.RecoveryCodes); err != nil {
			return nil, 0, err
		}
		if err := json.Unmarshal([]byte(transportJSON), &key.Transports); err != nil {
			return nil, 0, err
		}
		key.Confirmed = confirmed != 0
		key.SetupVerified = verified != 0
		key.PendingExpires = database.ScanTime(pending)
		key.CreatedAt = database.ScanTime(created)
		key.LastUsedAt = database.ScanTime(used)
		result = append(result, key)
	}
	return result, total, rows.Err()
}

// SavePendingPasskey stores a validated public credential without activating
// it. Recovery-key acknowledgment activates the credential later.
func (s *Store) SavePendingPasskey(ctx context.Context, key Passkey) error {
	var hashes []string
	if json.Unmarshal([]byte(key.RecoveryCodes), &hashes) != nil || len(hashes) != 10 || key.RecoveryDigest != security.HashToken(strings.Join(hashes, "\n")) || key.UserID < 1 || strings.TrimSpace(key.CredentialID) == "" || strings.TrimSpace(key.PublicKey) == "" || key.Name == "" || !key.SetupVerified || key.Confirmed || key.PendingExpires.IsZero() || key.AckHash == "" {
		return errors.New("store: invalid pending passkey")
	}
	transports, err := json.Marshal(key.Transports)
	if err != nil {
		return err
	}
	at := now()
	expiresAt := key.PendingExpires.UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		for _, query := range []string{
			`DELETE FROM recovery_acknowledgements WHERE user_type = 'user' AND user_id = ? AND used_at IS NULL`,
			`DELETE FROM recovery_keys WHERE user_type = 'user' AND user_id = ? AND state = 'pending_ack'`,
			`DELETE FROM passkeys WHERE user_id = ? AND confirmed = 0`,
			`DELETE FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'pending_setup'`,
		} {
			if _, err := tx.ExecContext(ctx, query, key.UserID); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx,
			`INSERT INTO passkeys (user_id, credential_id, public_key, sign_count, name, transports,
				confirmed, setup_verified, pending_expires_at, acknowledgement_hash,
				recovery_digest, recovery_codes, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?, ?, '', '[]', ?)`,
			key.UserID, key.CredentialID, key.PublicKey, key.SignCount, key.Name,
			string(transports), database.FormatTime(expiresAt), key.AckHash, database.FormatTime(at))
		if err != nil {
			if isUniqueViolation(err) {
				return ErrConflict
			}
			return err
		}
		passkeyID, err := result.LastInsertId()
		if err != nil {
			return err
		}
		if err := insertRecoveryKeysTx(ctx, tx, "user", key.UserID, key.AckHash, hashes, "pending_ack", at); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements
			(id_hash, user_type, user_id, credential_kind, credential_id, set_id, expires_at)
			VALUES (?, 'user', ?, 'passkey', ?, ?, ?)`, key.AckHash, key.UserID,
			strconv.FormatInt(passkeyID, 10), key.AckHash, expiresAt.Unix())
		return err
	})
}

// AcknowledgeUserPasskey activates the credential bound to acknowledgementHash
// and installs its recovery-key set on every active factor atomically.
func (s *Store) AcknowledgeUserPasskey(ctx context.Context, userID int64, acknowledgementHash string, at time.Time) error {
	if userID < 1 || acknowledgementHash == "" {
		return ErrNotFound
	}
	at = at.UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var credentialID, setID string
		var ackExpires int64
		if err := tx.QueryRowContext(ctx, `SELECT credential_id, set_id, expires_at
			FROM recovery_acknowledgements WHERE id_hash = ? AND user_type = 'user' AND user_id = ?
			AND credential_kind = 'passkey' AND used_at IS NULL`, acknowledgementHash, userID).
			Scan(&credentialID, &setID, &ackExpires); err != nil {
			return notFound(err)
		}
		passkeyID, err := strconv.ParseInt(credentialID, 10, 64)
		if err != nil || at.Unix() >= ackExpires {
			return ErrNotFound
		}
		var confirmed, verified int
		var expires any
		var storedHash string
		err = tx.QueryRowContext(ctx,
			`SELECT confirmed, setup_verified, pending_expires_at, acknowledgement_hash
			 FROM passkeys WHERE id = ? AND user_id = ?`, passkeyID, userID).Scan(
			&confirmed, &verified, &expires, &storedHash)
		if err != nil {
			return notFound(err)
		}
		pendingUntil := database.ScanTime(expires)
		if confirmed != 0 || verified != 1 || pendingUntil.IsZero() || !at.Before(pendingUntil) || !verifyRecoveryAck(storedHash, acknowledgementHash) {
			return ErrNotFound
		}
		var keyCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys
			WHERE user_type = 'user' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`,
			userID, setID).Scan(&keyCount); err != nil {
			return err
		}
		if keyCount != security.RecoveryKeyCount {
			return errors.New("store: pending passkey recovery keys are invalid")
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE passkeys SET confirmed = 1, pending_expires_at = NULL,
				acknowledgement_hash = '', recovery_digest = '', recovery_codes = '[]'
			 WHERE id = ? AND user_id = ? AND confirmed = 0 AND setup_verified = 1
			 AND acknowledgement_hash = ? AND pending_expires_at > ?`,
			passkeyID, userID, acknowledgementHash, database.FormatTime(at))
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
		if err := activateRecoveryKeySetTx(ctx, tx, "user", userID, setID, at); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE passkeys SET recovery_codes = '[]', recovery_digest = ''
			WHERE user_id = ? AND confirmed = 1`, userID)
		return err
	})
}

// DeleteUserPasskey revokes one credential only when it belongs to the caller.
func (s *Store) DeleteUserPasskey(ctx context.Context, userID, passkeyID int64) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM passkeys WHERE id = ? AND user_id = ? AND confirmed = 1`, passkeyID, userID)
	return affected(res, err)
}
