package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/model"
)

// sessionColumns is the column list shared by every session read.
const sessionColumns = `id, token_hash, user_id, ip_address, user_agent,
	two_factor_ok, source, idp_sid, idp_sub, created_at, last_active, expires_at`

// scanSession reads one row in sessionColumns order.
func scanSession(scan func(...any) error) (model.Session, error) {
	var (
		s                        model.Session
		twoFactor                int
		created, lastActive, exp any
	)
	err := scan(&s.ID, &s.Hash, &s.UserID, &s.IP, &s.UserAgent,
		&twoFactor, &s.Source, &s.IDPSID, &s.IDPSub, &created, &lastActive, &exp)
	if err != nil {
		return model.Session{}, err
	}
	s.TwoFactorOK = twoFactor != 0
	s.CreatedAt = database.ScanTime(created)
	s.LastActive = database.ScanTime(lastActive)
	s.ExpiresAt = database.ScanTime(exp)
	return s, nil
}

// CreateSession stores a session keyed by the hash of the identifier
// handed to the browser. The identifier itself is never persisted, so a
// database read cannot be replayed as a logged-in browser.
func (s *Store) CreateSession(ctx context.Context, sess model.Session) (model.Session, error) {
	ts := now()
	if sess.ID == "" {
		id, idErr := security.RandomString(32)
		if idErr != nil {
			return model.Session{}, idErr
		}
		sess.ID = id
	}
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO user_sessions (id, token_hash, user_id, ip_address,
			user_agent, two_factor_ok, source, idp_sid, idp_sub, created_at, last_active, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.Hash, sess.UserID, sess.IP, sess.UserAgent,
		boolInt(sess.TwoFactorOK), sessionSource(sess.Source), sess.IDPSID, sess.IDPSub, ts.Unix(),
		ts.Unix(), sess.ExpiresAt.Unix())
	if err != nil {
		return model.Session{}, err
	}
	sess.CreatedAt = ts
	sess.LastActive = ts
	return sess, nil
}

func sessionSource(source string) string {
	if source == "" {
		return "local"
	}
	return source
}

// SessionByHash reads a session by the hash of its identifier.
func (s *Store) SessionByHash(ctx context.Context, hash string) (model.Session, error) {
	var sess model.Session
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			sess, scanErr = scanSession(row.Scan)
			return scanErr
		},
		`SELECT `+sessionColumns+` FROM user_sessions WHERE token_hash = ?`, hash)
	return sess, notFound(err)
}

// ListSessions returns a user's live sessions, newest first, so the
// profile page can show where the account is signed in.
func (s *Store) ListSessions(ctx context.Context, userID int64) ([]model.Session, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+sessionColumns+` FROM user_sessions
		 WHERE user_id = ? ORDER BY last_active DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()

	var out []model.Session
	for rows.Next() {
		sess, scanErr := scanSession(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// ListSessionsPage returns one bounded page and the total number of live
// sessions belonging to the user.
func (s *Store) ListSessionsPage(ctx context.Context, userID int64, limit, offset int) ([]model.Session, int, error) {
	if userID < 1 || limit < 1 || limit > 250 || offset < 0 {
		return nil, 0, ErrNotFound
	}
	nowUnix := now().Unix()
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutReport, func(row *sql.Row) error {
		return row.Scan(&total)
	}, `SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND expires_at > ?`, userID, nowUnix); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutReport,
		`SELECT `+sessionColumns+` FROM user_sessions
		 WHERE user_id = ? AND expires_at > ?
		 ORDER BY last_active DESC, id DESC LIMIT ? OFFSET ?`, userID, nowUnix, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]model.Session, 0)
	for rows.Next() {
		item, scanErr := scanSession(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

// TouchSession stamps the last-active time on a live session.
func (s *Store) TouchSession(ctx context.Context, hash string) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE user_sessions SET last_active = ? WHERE token_hash = ?`,
		now().Unix(), hash)
	return affected(res, err)
}

// MarkSessionTwoFactor records that the session has satisfied the
// second factor.
func (s *Store) MarkSessionTwoFactor(ctx context.Context, hash string) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE user_sessions SET two_factor_ok = 1 WHERE token_hash = ?`, hash)
	return affected(res, err)
}

// DeleteSession ends one session.
func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM user_sessions WHERE token_hash = ?`, hash)
	return affected(res, err)
}

// DeleteUserSessions ends every session belonging to one user, which is
// what a password change and an account suspension both require.
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	_, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM user_sessions WHERE user_id = ?`, userID)
	return err
}

// RevokeExternalSessions removes every session created through one external provider.
func (s *Store) RevokeExternalSessions(ctx context.Context, source string) (int64, error) {
	if source == "" || source == "local" {
		return 0, ErrNotFound
	}
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM user_sessions WHERE source = ?`, source)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RevokeIDPSessions applies OIDC back-channel logout to matching provider sessions.
func (s *Store) RevokeIDPSessions(ctx context.Context, source, sid, sub string) (int64, error) {
	if source == "" || source == "local" || (sid == "" && sub == "") {
		return 0, ErrNotFound
	}
	query := `DELETE FROM user_sessions WHERE source = ? AND idp_sid = ?`
	args := []any{source, sid}
	if sid == "" {
		query = `DELETE FROM user_sessions WHERE source = ? AND idp_sub = ?`
		args = []any{source, sub}
	}
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PurgeExpiredSessions removes sessions past their absolute lifetime
// and reports how many rows went away. The scheduler calls it; nothing
// depends on it having run, because every read also checks the expiry.
func (s *Store) PurgeExpiredSessions(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM user_sessions WHERE expires_at <= ?`,
		cutoff.UTC().Unix())
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, nil
	}
	return n, nil
}
