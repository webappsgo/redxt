package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
)

// PartialSession identifies the account whose password was verified while
// withholding a regular session until a second factor is completed.
type PartialSession struct {
	AccountType string
	AccountID   int64
	IP          string
	UserAgent   string
	Source      string
	IDPSID      string
	IDPSub      string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// CreatePartialSession stores only the SHA-256 digest of a new, short-lived
// challenge credential and returns its plaintext once to the login flow.
func (s *Store) CreatePartialSession(ctx context.Context, accountType string, accountID int64, ip, agent string, lifetime time.Duration) (string, error) {
	return s.createPartialSession(ctx, accountType, accountID, ip, agent, lifetime, "local", "", "")
}

// CreateExternalPartialSession preserves provider attribution across the shared MFA challenge.
func (s *Store) CreateExternalPartialSession(ctx context.Context, accountType string, accountID int64, ip, agent string, lifetime time.Duration, source, idpSID, idpSub string) (string, error) {
	if source == "" || source == "local" {
		return "", errors.New("store: invalid external partial-session source")
	}
	return s.createPartialSession(ctx, accountType, accountID, ip, agent, lifetime, source, idpSID, idpSub)
}

func (s *Store) createPartialSession(ctx context.Context, accountType string, accountID int64, ip, agent string, lifetime time.Duration, source, idpSID, idpSub string) (string, error) {
	if (accountType != "admin" && accountType != "user") || accountID < 1 || lifetime <= 0 {
		return "", errors.New("store: invalid partial-session parameters")
	}
	token, err := security.GenerateOneShotToken()
	if err != nil {
		return "", err
	}
	created := now()
	_, err = database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO partial_sessions (token_hash, account_type, account_id,
			ip_address, user_agent, source, idp_sid, idp_sub, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		security.HashToken(token), accountType, accountID, ip, agent,
		source, idpSID, idpSub, database.FormatTime(created), database.FormatTime(created.Add(lifetime)))
	if err != nil {
		return "", err
	}
	return token, nil
}

// PendingPartialSession resolves an unexpired challenge without consuming it.
// The caller uses this only to verify the submitted factor before claiming it.
func (s *Store) PendingPartialSession(ctx context.Context, token string) (PartialSession, error) {
	if token == "" {
		return PartialSession{}, ErrNotFound
	}
	var partial PartialSession
	var created, expires any
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			return row.Scan(&partial.AccountType, &partial.AccountID, &partial.IP,
				&partial.UserAgent, &partial.Source, &partial.IDPSID, &partial.IDPSub, &created, &expires)
		}, `SELECT account_type, account_id, ip_address, user_agent, source, idp_sid, idp_sub, created_at, expires_at
			FROM partial_sessions WHERE token_hash = ?`, security.HashToken(token))
	if err != nil {
		return PartialSession{}, notFound(err)
	}
	partial.CreatedAt = database.ScanTime(created)
	partial.ExpiresAt = database.ScanTime(expires)
	if !time.Now().Before(partial.ExpiresAt) {
		_, _ = database.ExecContext(ctx, s.db, database.TimeoutWrite,
			`DELETE FROM partial_sessions WHERE token_hash = ?`, security.HashToken(token))
		return PartialSession{}, ErrNotFound
	}
	return partial, nil
}

// ConsumePartialSession claims a challenge once and only for its resolved
// account. Concurrent completions cannot both consume the same token.
func (s *Store) ConsumePartialSession(ctx context.Context, token, accountType string, accountID int64) (PartialSession, error) {
	if token == "" || (accountType != "admin" && accountType != "user") || accountID < 1 {
		return PartialSession{}, ErrNotFound
	}
	hash := security.HashToken(token)
	var partial PartialSession
	var created, expires any
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx,
			`SELECT account_type, account_id, ip_address, user_agent, source, idp_sid, idp_sub, created_at, expires_at
			 FROM partial_sessions WHERE token_hash = ?`, hash).Scan(
			&partial.AccountType, &partial.AccountID, &partial.IP, &partial.UserAgent, &partial.Source, &partial.IDPSID, &partial.IDPSub, &created, &expires); err != nil {
			return notFound(err)
		}
		partial.CreatedAt = database.ScanTime(created)
		partial.ExpiresAt = database.ScanTime(expires)
		if partial.AccountType != accountType || partial.AccountID != accountID || !time.Now().Before(partial.ExpiresAt) {
			return ErrNotFound
		}
		result, err := tx.ExecContext(ctx,
			`DELETE FROM partial_sessions WHERE token_hash = ? AND expires_at > ?`,
			hash, database.FormatTime(time.Now().UTC()))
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
		return nil
	})
	if err != nil {
		return PartialSession{}, err
	}
	return partial, nil
}

// ConsumeUserPartialRecovery atomically spends a user's recovery key and
// claims the matching login challenge, so concurrent attempts cannot burn
// multiple keys against the same partial session.
func (s *Store) ConsumeUserPartialRecovery(ctx context.Context, token string, userID int64, key string) (PartialSession, int, error) {
	if token == "" || userID < 1 {
		return PartialSession{}, 0, ErrNotFound
	}
	hash := security.HashToken(token)
	var partial PartialSession
	var created, expires any
	remainingCount := 0
	err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx,
			`SELECT account_type, account_id, ip_address, user_agent, source, idp_sid, idp_sub, created_at, expires_at
			 FROM partial_sessions WHERE token_hash = ?`, hash).Scan(
			&partial.AccountType, &partial.AccountID, &partial.IP, &partial.UserAgent, &partial.Source, &partial.IDPSID, &partial.IDPSub, &created, &expires); err != nil {
			return notFound(err)
		}
		partial.CreatedAt, partial.ExpiresAt = database.ScanTime(created), database.ScanTime(expires)
		if partial.AccountType != "user" || partial.AccountID != userID || !time.Now().Before(partial.ExpiresAt) {
			return ErrNotFound
		}
		var activeFactors bool
		if err := tx.QueryRowContext(ctx, `SELECT
			EXISTS(SELECT 1 FROM totp_secrets WHERE user_type = 'user' AND user_id = ? AND state = 'active') OR
			EXISTS(SELECT 1 FROM passkeys WHERE user_id = ? AND confirmed = 1)`, userID, userID).Scan(&activeFactors); err != nil {
			return err
		}
		if !activeFactors {
			return ErrNotFound
		}
		matched, remaining, err := consumeRecoveryKeyTx(ctx, tx, "user", userID, key, time.Now().UTC())
		if err != nil {
			return err
		}
		if !matched {
			return ErrNotFound
		}
		result, err := tx.ExecContext(ctx,
			`DELETE FROM partial_sessions WHERE token_hash = ? AND account_type = 'user' AND account_id = ? AND expires_at > ?`,
			hash, userID, database.FormatTime(time.Now().UTC()))
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil || changed != 1 {
			return ErrNotFound
		}
		remainingCount = remaining
		return nil
	})
	if err != nil {
		return PartialSession{}, 0, err
	}
	return partial, remainingCount, nil
}

// PurgePartialSessions removes expired login challenges.
func (s *Store) PurgePartialSessions(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM partial_sessions WHERE expires_at <= ?`, database.FormatTime(cutoff.UTC()))
	if err != nil {
		return 0, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, nil
	}
	return count, nil
}
