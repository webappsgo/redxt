package admin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	serverstore "github.com/webappsgo/redxt/src/server/store"
)

const adminMFAPendingLifetime = 15 * time.Minute

// AdminPasskeyChallenge binds an enrollment ceremony to its account,
// expected origin and RP ID. Challenge IDs are hashed and separately encrypted
// so an unexpired enrollment step can be replayed safely.
type AdminPasskeyChallenge struct {
	AdminID              int64
	ChallengeIDHash      string
	ChallengeIDEncrypted string
	OptionsJSON          string
	PartialTokenHash     string
	Purpose              string
	SessionData          string
	Origin               string
	RPID                 string
	Name                 string
	CreatedAt            time.Time
	ExpiresAt            time.Time
}

// AdminPasskey is a stored public credential and its account-owned metadata.
type AdminPasskey struct {
	ID           int64
	PublicID     string
	AdminID      int64
	CredentialID string
	PublicKey    string
	SignCount    uint32
	Name         string
	Transports   []string
	Confirmed    bool
	CreatedAt    time.Time
	LastUsedAt   time.Time
}

// AdminPasskeyView exposes only stable metadata, never WebAuthn key material.
type AdminPasskeyView struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at,omitempty"`
	OldName    string    `json:"-"`
}

// SaveAdminPrimaryPasskeyChallenge stores an anonymous discoverable assertion.
func (s *Store) SaveAdminPrimaryPasskeyChallenge(ctx context.Context, c AdminPasskeyChallenge) error {
	if c.ChallengeIDHash == "" || c.SessionData == "" || c.Origin == "" || c.RPID == "" || !c.ExpiresAt.After(c.CreatedAt) {
		return errors.New("admin: invalid primary passkey challenge")
	}
	c.CreatedAt, c.ExpiresAt = c.CreatedAt.UTC().Truncate(time.Second), c.ExpiresAt.UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM admin_primary_passkey_challenges WHERE expires_at <= ?`, database.FormatTime(c.CreatedAt)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO admin_primary_passkey_challenges
			(challenge_id_hash, session_data, origin, rp_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
			c.ChallengeIDHash, c.SessionData, c.Origin, c.RPID, database.FormatTime(c.CreatedAt), database.FormatTime(c.ExpiresAt))
		return err
	})
}

// ConsumeAdminPrimaryPasskeyChallenge atomically consumes one live challenge.
func (s *Store) ConsumeAdminPrimaryPasskeyChallenge(ctx context.Context, challengeHash string, at time.Time) (AdminPasskeyChallenge, error) {
	var c AdminPasskeyChallenge
	var created, expires any
	at = at.UTC().Truncate(time.Second)
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT challenge_id_hash, session_data, origin, rp_id, created_at, expires_at
			FROM admin_primary_passkey_challenges WHERE challenge_id_hash = ? AND expires_at > ?`,
			challengeHash, database.FormatTime(at)).Scan(&c.ChallengeIDHash, &c.SessionData, &c.Origin, &c.RPID, &created, &expires); err != nil {
			return notFound(err)
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM admin_primary_passkey_challenges WHERE challenge_id_hash = ?`, challengeHash)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return ErrNotFound
		}
		c.CreatedAt, c.ExpiresAt = database.ScanTime(created), database.ScanTime(expires)
		return nil
	})
	if err != nil {
		return AdminPasskeyChallenge{}, err
	}
	return c, nil
}

// SaveAdminPasskeyChallenge preserves a matching live registration challenge.
func (s *Store) SaveAdminPasskeyChallenge(ctx context.Context, c AdminPasskeyChallenge) (AdminPasskeyChallenge, error) {
	if c.AdminID < 1 || c.ChallengeIDHash == "" || c.ChallengeIDEncrypted == "" || c.OptionsJSON == "" || c.SessionData == "" || c.Origin == "" || c.RPID == "" || c.Name == "" || !c.ExpiresAt.After(c.CreatedAt) {
		return AdminPasskeyChallenge{}, errors.New("admin: invalid passkey challenge")
	}
	c.CreatedAt = c.CreatedAt.UTC().Truncate(time.Second)
	c.ExpiresAt = c.ExpiresAt.UTC().Truncate(time.Second)
	var saved AdminPasskeyChallenge
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		inserted, err := tx.ExecContext(ctx, `INSERT INTO admin_passkey_challenges
			(admin_id, challenge_id_hash, challenge_id_encrypted, options_json, session_data, origin, rp_id, name, purpose, partial_token_hash, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'registration', '', ?, ?)
			ON CONFLICT(admin_id) DO UPDATE SET challenge_id_hash = excluded.challenge_id_hash,
			challenge_id_encrypted = excluded.challenge_id_encrypted, options_json = excluded.options_json,
			session_data = excluded.session_data, origin = excluded.origin, rp_id = excluded.rp_id,
			name = excluded.name, purpose = 'registration', partial_token_hash = '',
			created_at = excluded.created_at, expires_at = excluded.expires_at
			WHERE admin_passkey_challenges.purpose != 'registration'
			OR admin_passkey_challenges.expires_at <= ?
			OR admin_passkey_challenges.origin != excluded.origin
			OR admin_passkey_challenges.rp_id != excluded.rp_id
			OR admin_passkey_challenges.name != excluded.name
			OR admin_passkey_challenges.challenge_id_encrypted = ''
			OR admin_passkey_challenges.options_json = ''`, c.AdminID, c.ChallengeIDHash,
			c.ChallengeIDEncrypted, c.OptionsJSON, c.SessionData, c.Origin, c.RPID, c.Name,
			database.FormatTime(c.CreatedAt), database.FormatTime(c.ExpiresAt), database.FormatTime(c.CreatedAt))
		if err != nil {
			return err
		}
		affected, err := inserted.RowsAffected()
		if err != nil {
			return err
		}
		if affected > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM admin_passkeys WHERE admin_id = ? AND confirmed = 0`, c.AdminID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_setup'`, c.AdminID); err != nil {
				return err
			}
		}
		var created, expires any
		if err := tx.QueryRowContext(ctx, `SELECT admin_id, challenge_id_hash, challenge_id_encrypted, options_json,
			session_data, origin, rp_id, name, purpose, partial_token_hash, created_at, expires_at
			FROM admin_passkey_challenges WHERE admin_id = ?`, c.AdminID).Scan(&saved.AdminID,
			&saved.ChallengeIDHash, &saved.ChallengeIDEncrypted, &saved.OptionsJSON, &saved.SessionData,
			&saved.Origin, &saved.RPID, &saved.Name, &saved.Purpose, &saved.PartialTokenHash, &created, &expires); err != nil {
			return err
		}
		saved.CreatedAt, saved.ExpiresAt = database.ScanTime(created), database.ScanTime(expires)
		return nil
	})
	return saved, err
}

// SaveAdminPasskeyLoginChallenge binds an assertion to an admin partial session.
func (s *Store) SaveAdminPasskeyLoginChallenge(ctx context.Context, c AdminPasskeyChallenge) error {
	if c.AdminID < 1 || c.ChallengeIDHash == "" || c.PartialTokenHash == "" || c.SessionData == "" || c.Origin == "" || c.RPID == "" || !c.ExpiresAt.After(c.CreatedAt) {
		return errors.New("admin: invalid passkey login challenge")
	}
	c.CreatedAt, c.ExpiresAt = c.CreatedAt.UTC().Truncate(time.Second), c.ExpiresAt.UTC().Truncate(time.Second)
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, `INSERT INTO admin_passkey_challenges
		(admin_id, challenge_id_hash, session_data, origin, rp_id, name, purpose, partial_token_hash, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, '', 'login', ?, ?, ?)
		ON CONFLICT(admin_id) DO UPDATE SET challenge_id_hash = excluded.challenge_id_hash,
		challenge_id_encrypted = '', options_json = '',
		session_data = excluded.session_data, origin = excluded.origin, rp_id = excluded.rp_id,
		name = '', purpose = 'login', partial_token_hash = excluded.partial_token_hash,
		created_at = excluded.created_at, expires_at = excluded.expires_at`, c.AdminID, c.ChallengeIDHash,
		c.SessionData, c.Origin, c.RPID, c.PartialTokenHash, database.FormatTime(c.CreatedAt), database.FormatTime(c.ExpiresAt))
	return err
}

// ConsumeAdminPasskeyLoginChallenge consumes an assertion challenge once.
func (s *Store) ConsumeAdminPasskeyLoginChallenge(ctx context.Context, adminID int64, partialHash, challengeHash string, at time.Time) (AdminPasskeyChallenge, error) {
	var c AdminPasskeyChallenge
	var created, expires any
	at = at.UTC().Truncate(time.Second)
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT admin_id, challenge_id_hash, partial_token_hash, session_data, origin, rp_id, created_at, expires_at
			FROM admin_passkey_challenges WHERE admin_id = ? AND purpose = 'login' AND partial_token_hash = ? AND challenge_id_hash = ? AND expires_at > ?`,
			adminID, partialHash, challengeHash, database.FormatTime(at)).Scan(&c.AdminID, &c.ChallengeIDHash, &c.PartialTokenHash, &c.SessionData, &c.Origin, &c.RPID, &created, &expires); err != nil {
			return notFound(err)
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM admin_passkey_challenges WHERE admin_id = ? AND purpose = 'login' AND partial_token_hash = ? AND challenge_id_hash = ?`, adminID, partialHash, challengeHash)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return ErrNotFound
		}
		c.CreatedAt, c.ExpiresAt = database.ScanTime(created), database.ScanTime(expires)
		return nil
	})
	if err != nil {
		return AdminPasskeyChallenge{}, err
	}
	return c, nil
}

// SaveAdminPasskeyReauthChallenge stores a short-lived assertion challenge for
// an authenticated admin's sensitive action.
func (s *Store) SaveAdminPasskeyReauthChallenge(ctx context.Context, c AdminPasskeyChallenge) error {
	if c.AdminID < 1 || c.ChallengeIDHash == "" || c.SessionData == "" || c.Origin == "" || c.RPID == "" || !c.ExpiresAt.After(c.CreatedAt) {
		return errors.New("admin: invalid passkey reauthentication challenge")
	}
	c.CreatedAt, c.ExpiresAt = c.CreatedAt.UTC().Truncate(time.Second), c.ExpiresAt.UTC().Truncate(time.Second)
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, `INSERT INTO admin_passkey_challenges
		(admin_id, challenge_id_hash, session_data, origin, rp_id, name, purpose, partial_token_hash, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, '', 'reauth', '', ?, ?)
		ON CONFLICT(admin_id) DO UPDATE SET challenge_id_hash = excluded.challenge_id_hash,
		challenge_id_encrypted = '', options_json = '', session_data = excluded.session_data,
		origin = excluded.origin, rp_id = excluded.rp_id, name = '', purpose = 'reauth',
		partial_token_hash = '', created_at = excluded.created_at, expires_at = excluded.expires_at`,
		c.AdminID, c.ChallengeIDHash, c.SessionData, c.Origin, c.RPID,
		database.FormatTime(c.CreatedAt), database.FormatTime(c.ExpiresAt))
	return err
}

// ConsumeAdminPasskeyReauthChallenge atomically consumes a live challenge.
func (s *Store) ConsumeAdminPasskeyReauthChallenge(ctx context.Context, adminID int64, challengeHash string, at time.Time) (AdminPasskeyChallenge, error) {
	var c AdminPasskeyChallenge
	var created, expires any
	at = at.UTC().Truncate(time.Second)
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT admin_id, challenge_id_hash, session_data, origin, rp_id, created_at, expires_at
			FROM admin_passkey_challenges WHERE admin_id = ? AND purpose = 'reauth' AND challenge_id_hash = ? AND expires_at > ?`,
			adminID, challengeHash, database.FormatTime(at)).Scan(&c.AdminID, &c.ChallengeIDHash,
			&c.SessionData, &c.Origin, &c.RPID, &created, &expires); err != nil {
			return notFound(err)
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM admin_passkey_challenges WHERE admin_id = ? AND purpose = 'reauth' AND challenge_id_hash = ?`, adminID, challengeHash)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return ErrNotFound
		}
		c.CreatedAt, c.ExpiresAt = database.ScanTime(created), database.ScanTime(expires)
		return nil
	})
	if err != nil {
		return AdminPasskeyChallenge{}, err
	}
	return c, nil
}

// UpdateAdminPasskeyUsage performs a compare-and-swap on an authenticator counter.
func (s *Store) UpdateAdminPasskeyUsage(ctx context.Context, adminID, passkeyID int64, previous, next uint32, at time.Time) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE admin_passkeys SET sign_count = ?, last_used_at = ? WHERE id = ? AND admin_id = ? AND confirmed = 1 AND sign_count = ?`,
		next, database.FormatTime(at.UTC()), passkeyID, adminID, previous)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return ErrNotFound
	}
	return nil
}

// ConsumeAdminPasskeyChallenge deletes and returns one unexpired matching
// challenge, so registration cannot replay a ceremony.
func (s *Store) ConsumeAdminPasskeyChallenge(ctx context.Context, adminID int64, challengeHash string, at time.Time) (AdminPasskeyChallenge, error) {
	if adminID < 1 || challengeHash == "" {
		return AdminPasskeyChallenge{}, ErrNotFound
	}
	at = at.UTC().Truncate(time.Second)
	var c AdminPasskeyChallenge
	var created, expires any
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT admin_id, challenge_id_hash, session_data, origin, rp_id, name, created_at, expires_at
			FROM admin_passkey_challenges WHERE admin_id = ? AND purpose = 'registration' AND challenge_id_hash = ? AND expires_at > ?`,
			adminID, challengeHash, database.FormatTime(at)).Scan(&c.AdminID, &c.ChallengeIDHash, &c.SessionData,
			&c.Origin, &c.RPID, &c.Name, &created, &expires); err != nil {
			return notFound(err)
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM admin_passkey_challenges WHERE admin_id = ? AND purpose = 'registration' AND challenge_id_hash = ? AND expires_at > ?`,
			adminID, challengeHash, database.FormatTime(at))
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return ErrNotFound
		}
		c.CreatedAt, c.ExpiresAt = database.ScanTime(created), database.ScanTime(expires)
		return nil
	})
	if err != nil {
		return AdminPasskeyChallenge{}, err
	}
	return c, nil
}

// SavePendingAdminPasskey stores only a validated public credential and
// hashed one-time recovery keys. Recovery material remains pending.
func (s *Store) SavePendingAdminPasskey(ctx context.Context, key AdminPasskey, ackHash, recoveryDigest string, recoveryHashes []string, at time.Time) error {
	if key.AdminID < 1 || key.CredentialID == "" || key.PublicKey == "" || key.Name == "" || ackHash == "" || recoveryDigest == "" || len(recoveryHashes) != security.RecoveryKeyCount {
		return errors.New("admin: invalid pending passkey")
	}
	if err := validateAdminRecoveryHashes(key.AdminID, recoveryHashes); err != nil {
		return err
	}
	if key.PublicID == "" {
		key.PublicID = uuid.NewString()
	}
	if _, err := uuid.Parse(key.PublicID); err != nil {
		return errors.New("admin: invalid passkey public ID")
	}
	transports, err := json.Marshal(key.Transports)
	if err != nil {
		return err
	}
	at = at.UTC().Truncate(time.Second)
	expires := at.Add(adminMFAPendingLifetime)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ? AND used_at IS NULL`, key.AdminID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`, key.AdminID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM admin_passkeys WHERE admin_id = ? AND confirmed = 0`, key.AdminID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO admin_passkeys
			(admin_id, public_id, credential_id, public_key, sign_count, name, transports, confirmed, pending_expires_at,
			 acknowledgement_hash, recovery_digest, recovery_codes, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, '[]', ?)`, key.AdminID, key.PublicID, key.CredentialID, key.PublicKey,
			key.SignCount, key.Name, string(transports), database.FormatTime(expires), ackHash,
			recoveryDigest, database.FormatTime(at))
		if err != nil {
			return err
		}
		var passkeyID int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM admin_passkeys WHERE admin_id = ? AND public_id = ? AND confirmed = 0`, key.AdminID, key.PublicID).Scan(&passkeyID); err != nil {
			return err
		}
		if err := insertAdminRecoveryKeysTx(ctx, tx, key.AdminID, ackHash, recoveryHashes, "pending_ack", at); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements
			(id_hash, user_type, user_id, credential_kind, credential_id, set_id, expires_at)
			VALUES (?, 'admin', ?, 'passkey', ?, ?, ?)`, ackHash, key.AdminID, strconv.FormatInt(passkeyID, 10), ackHash, database.FormatTime(expires))
		return err
	})
}

// AcknowledgeAdminPasskey activates only the pending credential and recovery
// set identified by the one-use acknowledgment token.
func (s *Store) AcknowledgeAdminPasskey(ctx context.Context, adminID int64, ackHash string, at time.Time) error {
	if adminID < 1 || ackHash == "" {
		return ErrNotFound
	}
	at = at.UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var storedAck string
		var passkeyID int64
		if err := tx.QueryRowContext(ctx, `SELECT id, acknowledgement_hash
			FROM admin_passkeys WHERE admin_id = ? AND confirmed = 0 AND pending_expires_at > ?`,
			adminID, database.FormatTime(at)).Scan(&passkeyID, &storedAck); err != nil {
			return notFound(err)
		}
		if subtle.ConstantTimeCompare([]byte(storedAck), []byte(ackHash)) != 1 {
			return ErrNotFound
		}
		var pendingKeys int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_keys
			WHERE user_type = 'admin' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`, adminID, ackHash).Scan(&pendingKeys); err != nil || pendingKeys != security.RecoveryKeyCount {
			return ErrNotFound
		}
		var credentialID, setID string
		if err := tx.QueryRowContext(ctx, `SELECT credential_id, set_id FROM recovery_acknowledgements
			WHERE id_hash = ? AND user_type = 'admin' AND user_id = ? AND credential_kind = 'passkey'
			AND used_at IS NULL AND expires_at > ?`, ackHash, adminID, database.FormatTime(at)).Scan(&credentialID, &setID); err != nil {
			return ErrNotFound
		}
		if credentialID != strconv.FormatInt(passkeyID, 10) || setID != ackHash {
			return ErrNotFound
		}
		ack, err := tx.ExecContext(ctx, `UPDATE recovery_acknowledgements SET used_at = ?
			WHERE id_hash = ? AND user_type = 'admin' AND user_id = ? AND credential_kind = 'passkey'
			AND used_at IS NULL AND expires_at > ?`, database.FormatTime(at), ackHash, adminID, database.FormatTime(at))
		if err != nil {
			return err
		}
		if changed, err := ack.RowsAffected(); err != nil || changed != 1 {
			return ErrNotFound
		}
		result, err := tx.ExecContext(ctx, `UPDATE admin_passkeys SET confirmed = 1, pending_expires_at = NULL,
			acknowledgement_hash = '', recovery_codes = '[]' WHERE id = ? AND admin_id = ? AND confirmed = 0 AND pending_expires_at > ?`,
			passkeyID, adminID, database.FormatTime(at))
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return ErrNotFound
		}
		result, err = tx.ExecContext(ctx, `UPDATE recovery_keys SET state = 'active'
			WHERE user_type = 'admin' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`, adminID, setID)
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil || changed != security.RecoveryKeyCount {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND set_id <> ? AND state = 'active'`, adminID, setID)
		return err
	})
}

// AdminPasskeys lists active credentials owned by one admin.
func (s *Store) AdminPasskeys(ctx context.Context, adminID int64) (keys []AdminPasskey, retErr error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple, `SELECT id, public_id, admin_id,
		credential_id, public_key, sign_count, name, transports, confirmed, created_at, last_used_at
		FROM admin_passkeys WHERE admin_id = ? AND confirmed = 1 ORDER BY created_at, id`, adminID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() {
		if err := rows.Close(); err != nil && retErr == nil {
			retErr = err
		}
	}()
	for rows.Next() {
		var key AdminPasskey
		var transports string
		var confirmed int
		var created, used any
		if err := rows.Scan(&key.ID, &key.PublicID, &key.AdminID, &key.CredentialID, &key.PublicKey, &key.SignCount,
			&key.Name, &transports, &confirmed, &created, &used); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(transports), &key.Transports); err != nil {
			return nil, err
		}
		key.Confirmed = confirmed != 0
		key.CreatedAt, key.LastUsedAt = database.ScanTime(created), database.ScanTime(used)
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// AdminIDByConfirmedPasskey resolves a discoverable credential without
// exposing account identifiers until the assertion is verified.
func (s *Store) AdminIDByConfirmedPasskey(ctx context.Context, credentialID string) (int64, error) {
	var adminID int64
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&adminID)
	}, `SELECT admin_id FROM admin_passkeys WHERE credential_id = ? AND confirmed = 1`, credentialID)
	return adminID, notFound(err)
}

// RenameAdminPasskey updates only the owner's active credential label.
func (s *Store) RenameAdminPasskey(ctx context.Context, adminID int64, publicID, name string) (AdminPasskeyView, error) {
	var view AdminPasskeyView
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var created, used any
		if err := tx.QueryRowContext(ctx, `SELECT public_id, name, created_at, last_used_at FROM admin_passkeys
			WHERE admin_id = ? AND public_id = ? AND confirmed = 1`, adminID, publicID).Scan(&view.ID, &view.Name, &created, &used); err != nil {
			return notFound(err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE admin_passkeys SET name = ? WHERE admin_id = ? AND public_id = ? AND confirmed = 1`, name, adminID, publicID); err != nil {
			return err
		}
		view.OldName = view.Name
		view.Name = name
		view.CreatedAt, view.LastUsedAt = database.ScanTime(created), database.ScanTime(used)
		return nil
	})
	if err != nil {
		return AdminPasskeyView{}, err
	}
	return view, nil
}

// DeleteAdminPasskey revokes one active credential owned by the admin.
func (s *Store) DeleteAdminPasskey(ctx context.Context, adminID int64, publicID string) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM admin_passkeys WHERE admin_id = ? AND public_id = ? AND confirmed = 1`, adminID, publicID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return ErrNotFound
		}
		var passkeys, totp int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_passkeys WHERE admin_id = ? AND confirmed = 1`, adminID).Scan(&passkeys); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'active'`, adminID).Scan(&totp); err != nil {
			return err
		}
		if passkeys == 0 && totp == 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ?`, adminID); err != nil {
				return err
			}
		}
		return nil
	})
}

// AdminTOTPEnrollment is the encrypted TOTP seed and its activation state.
type AdminTOTPEnrollment struct {
	AdminID          int64
	SecretEncrypted  string
	KeyVersion       int
	Confirmed        bool
	SetupVerified    bool
	PendingExpiresAt time.Time
	CreatedAt        time.Time
}

// AdminMFAStatus contains only information safe to show to the owning admin.
type AdminMFAStatus struct {
	TOTPEnabled       bool `json:"totp_enabled"`
	PasskeyCount      int  `json:"passkey_count"`
	RecoveryKeysCount int  `json:"recovery_keys_remaining"`
}

// AdminTOTP reads the Server Admin's enrollment without crossing into the
// Regular User TOTP table.
func (s *Store) AdminTOTP(ctx context.Context, adminID int64) (AdminTOTPEnrollment, error) {
	var enrollment AdminTOTPEnrollment
	var state string
	var pending, created sql.NullInt64
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			return row.Scan(&enrollment.AdminID, &enrollment.SecretEncrypted, &state, &pending, &created)
		}, `SELECT user_id, secret, state, pending_expires_at, created_at
			FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`, adminID)
	if err != nil {
		return AdminTOTPEnrollment{}, notFound(err)
	}
	enrollment.KeyVersion = database.TOTPSecretKeyVersion(enrollment.SecretEncrypted)
	enrollment.SecretEncrypted = database.DecodeTOTPSecret(enrollment.SecretEncrypted)
	enrollment.Confirmed = state == "active"
	enrollment.SetupVerified = state == "pending_ack"
	if pending.Valid && pending.Int64 > 0 {
		enrollment.PendingExpiresAt = time.Unix(pending.Int64, 0).UTC()
	}
	if created.Valid && created.Int64 > 0 {
		enrollment.CreatedAt = time.Unix(created.Int64, 0).UTC()
	}
	return enrollment, nil
}

// SavePendingAdminTOTP begins an enrollment or preserves an unexpired one.
// The encrypted seed is never persisted in plaintext and expires after 15 minutes.
func (s *Store) SavePendingAdminTOTP(ctx context.Context, adminID int64, encrypted string, keyVersion int, at time.Time) error {
	if adminID < 1 || encrypted == "" || keyVersion < 1 {
		return errors.New("admin: invalid pending TOTP enrollment")
	}
	at = at.UTC().Truncate(time.Second)
	expires := at.Add(adminMFAPendingLifetime)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		clearOtherPendingFactors := func() error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_acknowledgements WHERE user_type = 'admin' AND user_id = ? AND used_at IS NULL`, adminID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack'`, adminID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM admin_passkey_challenges WHERE admin_id = ?`, adminID); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM admin_passkeys WHERE admin_id = ? AND confirmed = 0`, adminID)
			return err
		}
		result, err := tx.ExecContext(ctx,
			`UPDATE totp_secrets SET secret = ?, state = 'pending_setup', pending_expires_at = ?, created_at = ?
			 WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_setup' AND pending_expires_at <= ?`,
			database.EncodeTOTPSecret(encrypted), expires.Unix(), at.Unix(), adminID, at.Unix())
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if n > 0 {
			return clearOtherPendingFactors()
		}
		var enrollmentCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`, adminID).Scan(&enrollmentCount); err != nil {
			return err
		}
		if enrollmentCount == 0 {
			result, err := tx.ExecContext(ctx,
				`INSERT INTO totp_secrets (user_type, user_id, secret, state, pending_expires_at, created_at)
					 VALUES ('admin', ?, ?, 'pending_setup', ?, ?) ON CONFLICT(user_type, user_id) DO NOTHING`,
				adminID, database.EncodeTOTPSecret(encrypted), expires.Unix(), at.Unix())
			if err != nil {
				return err
			}
			if n, err := result.RowsAffected(); err != nil {
				return err
			} else if n > 0 {
				return clearOtherPendingFactors()
			}
		}
		var state string
		var pending sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT state, pending_expires_at
			FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`, adminID).Scan(&state, &pending); err != nil {
			return err
		}
		if state == "pending_setup" && pending.Valid && pending.Int64 > at.Unix() {
			return nil
		}
		return errors.New("admin: active or expired TOTP enrollment must be resolved before starting another")
	})
}

// ConfirmPendingAdminTOTP commits verified status and recovery-key hashes
// together, so a code cannot be replayed to replace or redisplay the keys.
func (s *Store) ConfirmPendingAdminTOTP(ctx context.Context, adminID int64, hashes []string, ackHash string, at time.Time) error {
	if err := validateAdminRecoveryHashes(adminID, hashes); err != nil {
		return err
	}
	if ackHash == "" {
		return errors.New("admin: recovery-key acknowledgment is required")
	}
	at = at.UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE totp_secrets SET state = 'pending_ack'
			 WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_setup' AND pending_expires_at > ?`,
			adminID, at.Unix())
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'active'`, adminID); err != nil {
			return err
		}
		if err := insertAdminRecoveryKeysTx(ctx, tx, adminID, ackHash, hashes, "pending_ack", at); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO recovery_acknowledgements
			(id_hash, user_type, user_id, credential_kind, credential_id, set_id, expires_at)
			VALUES (?, 'admin', ?, 'totp', ?, ?, ?)`, ackHash, adminID, strconv.FormatInt(adminID, 10), ackHash, at.Add(adminMFAPendingLifetime).Unix())
		return err
	})
}

func insertAdminRecoveryKeysTx(ctx context.Context, tx *sql.Tx, adminID int64, setID string, hashes []string, state string, at time.Time) error {
	if err := validateAdminRecoveryHashes(adminID, hashes); err != nil || setID == "" || (state != "pending_ack" && state != "active") {
		return errors.New("admin: invalid recovery-key set")
	}
	for _, value := range hashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO recovery_keys (user_type, user_id, set_id, key_hash, state, created_at)
			VALUES ('admin', ?, ?, ?, ?, ?)`, adminID, setID, value, state, at.UTC().Unix()); err != nil {
			return err
		}
	}
	return nil
}

// ReplaceAdminRecoveryCodeHashes installs the ten one-time recovery-key
// hashes returned during first-factor enrollment. Plaintext keys never enter
// the store layer.
func (s *Store) ReplaceAdminRecoveryCodeHashes(ctx context.Context, adminID int64, hashes []string) error {
	if err := validateAdminRecoveryHashes(adminID, hashes); err != nil {
		return err
	}
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ?`, adminID); err != nil {
			return err
		}
		return insertAdminRecoveryKeysTx(ctx, tx, adminID, uuid.NewString(), hashes, "active", time.Now().UTC())
	})
}

func validateAdminRecoveryHashes(adminID int64, hashes []string) error {
	if adminID < 1 || len(hashes) != security.RecoveryKeyCount {
		return errors.New("admin: exactly ten recovery-key hashes are required")
	}
	seen := make(map[string]struct{}, len(hashes))
	for _, value := range hashes {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != sha256.Size {
			return errors.New("admin: recovery-key hashes must be SHA-256 values")
		}
		if _, exists := seen[value]; exists {
			return errors.New("admin: recovery-key hashes must be unique")
		}
		seen[value] = struct{}{}
	}
	return nil
}

// AcknowledgeAdminMFA activates every still-pending first factor only after
// all ten recovery keys have been stored. Expired pending credentials cannot
// become usable.
func (s *Store) AcknowledgeAdminMFA(ctx context.Context, adminID int64, ackHash string, at time.Time) error {
	if adminID < 1 || ackHash == "" {
		return ErrNotFound
	}
	at = at.UTC().Truncate(time.Second)
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var credentialID, setID string
		if err := tx.QueryRowContext(ctx, `SELECT credential_id, set_id FROM recovery_acknowledgements
			WHERE id_hash = ? AND user_type = 'admin' AND user_id = ? AND credential_kind = 'totp'
			AND used_at IS NULL AND expires_at > ?`, ackHash, adminID, at.Unix()).Scan(&credentialID, &setID); err != nil {
			return notFound(err)
		}
		credentialOwner, err := strconv.ParseInt(credentialID, 10, 64)
		if err != nil || credentialOwner != adminID || setID != ackHash {
			return ErrNotFound
		}
		result, err := tx.ExecContext(ctx, `UPDATE recovery_acknowledgements SET used_at = ?
			WHERE id_hash = ? AND user_type = 'admin' AND user_id = ? AND credential_kind = 'totp' AND used_at IS NULL AND expires_at > ?`, at.Unix(), ackHash, adminID, at.Unix())
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return ErrNotFound
		}
		result, err = tx.ExecContext(ctx,
			`UPDATE totp_secrets SET state = 'active', pending_expires_at = NULL
			 WHERE user_type = 'admin' AND user_id = ? AND state = 'pending_ack' AND pending_expires_at > ?`,
			adminID, at.Unix())
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return ErrNotFound
		}
		result, err = tx.ExecContext(ctx, `UPDATE recovery_keys SET state = 'active' WHERE user_type = 'admin' AND user_id = ? AND set_id = ? AND state = 'pending_ack' AND used_at IS NULL`, adminID, setID)
		if err != nil {
			return err
		}
		if changed, err = result.RowsAffected(); err != nil || changed != security.RecoveryKeyCount {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND set_id <> ? AND state = 'active'`, adminID, setID)
		return err
	})
}

// AdminMFAStatus returns the owning admin's enabled factors and unused
// recovery-key count. Pending credentials are not reported as enabled.
func (s *Store) AdminMFAStatus(ctx context.Context, adminID int64) (AdminMFAStatus, error) {
	var status AdminMFAStatus
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			return row.Scan(&status.TOTPEnabled, &status.PasskeyCount, &status.RecoveryKeysCount)
		}, `SELECT EXISTS(SELECT 1 FROM totp_secrets WHERE user_type = 'admin' AND user_id = ? AND state = 'active'),
			(SELECT COUNT(*) FROM admin_passkeys WHERE admin_id = ? AND confirmed = 1),
			(SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'active' AND used_at IS NULL)`,
		adminID, adminID, adminID)
	if err != nil {
		return AdminMFAStatus{}, err
	}
	return status, nil
}

// ConsumeAdminRecoveryKey marks one matching recovery key as used. The hash
// is compared after canonicalizing the case-insensitive documented format.
func (s *Store) ConsumeAdminRecoveryKey(ctx context.Context, adminID int64, key string, at time.Time) (bool, error) {
	hash, ok := security.HashRecoveryKey(key)
	if adminID < 1 || !ok {
		return false, nil
	}
	var matched bool
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE recovery_keys SET used_at = ?
			WHERE user_type = 'admin' AND user_id = ? AND state = 'active' AND key_hash = ? AND used_at IS NULL`,
			at.UTC().Truncate(time.Second).Unix(), adminID, hash)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		matched = changed == 1
		return err
	})
	return matched, err
}

// ConsumeAdminPartialRecovery atomically spends a recovery key and claims
// the matching shared login challenge.
func (s *Store) ConsumeAdminPartialRecovery(ctx context.Context, token string, adminID int64, key string) (serverstore.PartialSession, int, error) {
	keyHash, valid := security.HashRecoveryKey(key)
	if token == "" || adminID < 1 || !valid {
		return serverstore.PartialSession{}, 0, ErrInvalidCredentials
	}
	partialHash := security.HashToken(token)
	var partial serverstore.PartialSession
	var createdRaw, expiresRaw any
	remaining := 0
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx,
			`SELECT account_type, account_id, ip_address, user_agent, source, idp_sid, idp_sub, created_at, expires_at
			 FROM partial_sessions WHERE token_hash = ?`, partialHash).Scan(
			&partial.AccountType, &partial.AccountID, &partial.IP, &partial.UserAgent, &partial.Source, &partial.IDPSID, &partial.IDPSub, &createdRaw, &expiresRaw); err != nil {
			return ErrInvalidCredentials
		}
		partial.CreatedAt, partial.ExpiresAt = database.ScanTime(createdRaw), database.ScanTime(expiresRaw)
		if partial.AccountType != "admin" || partial.AccountID != adminID || !time.Now().UTC().Before(partial.ExpiresAt) {
			return ErrInvalidCredentials
		}
		result, err := tx.ExecContext(ctx,
			`UPDATE recovery_keys SET used_at = ?
			 WHERE user_type = 'admin' AND user_id = ? AND state = 'active' AND key_hash = ? AND used_at IS NULL`,
			time.Now().UTC().Truncate(time.Second).Unix(), adminID, keyHash)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrInvalidCredentials
		}
		result, err = tx.ExecContext(ctx,
			`DELETE FROM partial_sessions WHERE token_hash = ? AND account_type = 'admin' AND account_id = ? AND expires_at > ?`,
			partialHash, adminID, database.FormatTime(time.Now().UTC()))
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrInvalidCredentials
		}
		return tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM recovery_keys WHERE user_type = 'admin' AND user_id = ? AND state = 'active' AND used_at IS NULL`, adminID).Scan(&remaining)
	})
	if err != nil {
		return serverstore.PartialSession{}, 0, err
	}
	return partial, remaining, nil
}

// DeleteAdminTOTP removes the owning admin's TOTP secret. Recovery keys remain
// available when another confirmed factor still depends on them.
func (s *Store) DeleteAdminTOTP(ctx context.Context, adminID int64) error {
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`, adminID); err != nil {
			return err
		}
		var passkeyCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM admin_passkeys WHERE admin_id = ? AND confirmed = 1`, adminID).Scan(&passkeyCount); err != nil {
			return err
		}
		if passkeyCount == 0 {
			_, err := tx.ExecContext(ctx, `DELETE FROM recovery_keys WHERE user_type = 'admin' AND user_id = ?`, adminID)
			return err
		}
		return nil
	})
}
