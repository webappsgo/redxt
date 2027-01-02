package admin

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/webappsgo/redxt/src/database"
	serverstore "github.com/webappsgo/redxt/src/server/store"
)

// Store reads and writes user-account data and Server Admin sessions.
type Store struct {
	db        *database.DB
	sessionDB *database.DB
}

// NewStore returns a Store backed by one database handle for both account and
// session tables. Production callers use NewStoreWithSessionDB.
func NewStore(db *database.DB) *Store {
	return NewStoreWithSessionDB(db, db)
}

// NewStoreWithSessionDB separates user-owned accounts from server-owned admin
// sessions, matching the SQLite file split and remote table prefixes.
func NewStoreWithSessionDB(usersDB, serverDB *database.DB) *Store {
	if serverDB == nil {
		serverDB = usersDB
	}
	return &Store{db: usersDB, sessionDB: serverDB}
}

var (
	// ErrNotFound reports that no row matched.
	ErrNotFound = errors.New("admin: not found")
	// ErrConflict reports a uniqueness violation on username or email.
	ErrConflict = errors.New("admin: already exists")
)

// notFound maps a driver's no-rows error onto ErrNotFound and leaves
// every other error untouched.
func notFound(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) || database.IsNotFound(err) {
		return ErrNotFound
	}
	return err
}

// now returns the current UTC time truncated to the second, which is
// the resolution the TIMESTAMP columns store.
func now() time.Time {
	return time.Now().UTC().Truncate(time.Second)
}

// boolInt converts a Go bool to the INTEGER the schema stores.
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// isUniqueViolation reports whether err is a uniqueness failure. The
// supported drivers word this differently, so the check is on the
// message rather than on a driver-specific error type, which would
// otherwise force a build tag per driver.
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "unique constraint"):
		return true
	case strings.Contains(msg, "duplicate key"):
		return true
	case strings.Contains(msg, "duplicate entry"):
		return true
	case strings.Contains(msg, "constraint failed: unique"):
		return true
	case strings.Contains(msg, "violation of unique"):
		return true
	}
	return false
}

// adminColumns is the column list every admin read shares.
const adminColumns = `id, username, email, email_verified, notification_email, notification_email_verified, password_hash, must_change_pw,
	disabled, failed_logins, locked_until, permanent_locked,
	last_login_at, created_at, updated_at, pgp_public_key, source, COALESCE(external_id, ''), groups, last_sync, password_changed_at`

// scanAdmin reads one row in adminColumns order. The timestamp columns
// are scanned into any because the supported drivers disagree on
// whether a TIMESTAMP arrives as a string or a time.Time.
func scanAdmin(scan func(...any) error) (Admin, error) {
	var (
		a                                                               Admin
		notificationEmail                                               sql.NullString
		mustChange, disabled, permanentLocked                           int
		emailVerified, notificationEmailVerified                        int
		lockedUntil, lastLogin, created, upd, lastSync, passwordChanged any
	)
	err := scan(&a.ID, &a.Username, &a.Email, &emailVerified, &notificationEmail, &notificationEmailVerified, &a.PasswordHash,
		&mustChange, &disabled, &a.FailedLogins, &lockedUntil, &permanentLocked,
		&lastLogin, &created, &upd, &a.PGPPublicKey, &a.Source, &a.ExternalID, &a.Groups, &lastSync, &passwordChanged)
	if err != nil {
		return Admin{}, err
	}
	a.MustChangePassword = mustChange != 0
	a.EmailVerified = emailVerified != 0
	if notificationEmail.Valid {
		a.NotificationEmail = notificationEmail.String
	}
	a.NotificationEmailVerified = notificationEmailVerified != 0
	a.Disabled = disabled != 0
	a.LockedUntil = database.ScanTime(lockedUntil)
	a.PermanentlyLocked = permanentLocked != 0
	a.LastLoginAt = database.ScanTime(lastLogin)
	a.CreatedAt = database.ScanTime(created)
	a.UpdatedAt = database.ScanTime(upd)
	a.LastSyncAt = database.ScanTime(lastSync)
	a.PasswordChangedAt = database.ScanTime(passwordChanged)
	return a, nil
}

// UpdatePGPPublicKey stores the authenticated admin's validated notification key.
func (s *Store) UpdatePGPPublicKey(ctx context.Context, adminID int64, armored string) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE admins SET pgp_public_key = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, armored, adminID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateAdmin inserts a Server Admin and returns the stored row.
//
// The caller supplies an already-hashed password; the store never sees
// a plaintext credential and never hashes one, so there is exactly one
// hashing path in the codebase.
func (s *Store) CreateAdmin(ctx context.Context, a Admin) (Admin, error) {
	ts := now()
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO admins (username, email, password_hash, must_change_pw,
			disabled, created_at, updated_at, source, external_id, groups, last_sync, password_changed_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?)`,
		a.Username, a.Email, a.PasswordHash, boolInt(a.MustChangePassword),
		boolInt(a.Disabled), database.FormatTime(ts), database.FormatTime(ts), adminExternalSource(a.Source), a.ExternalID, adminExternalGroups(a.Groups), adminNullableTime(a.LastSyncAt), adminPasswordChangedTime(a.PasswordChangedAt, ts))
	if err != nil {
		if isUniqueViolation(err) {
			return Admin{}, ErrConflict
		}
		return Admin{}, err
	}

	id, err := res.LastInsertId()
	if err != nil {
		return s.AdminByUsername(ctx, a.Username)
	}
	return s.AdminByID(ctx, id)
}

func adminPasswordChangedTime(value, fallback time.Time) string {
	if value.IsZero() {
		value = fallback
	}
	return database.FormatTime(value)
}

func adminExternalSource(value string) string {
	if value == "" {
		return "local"
	}
	return value
}

func adminExternalGroups(value string) string {
	if value == "" {
		return "[]"
	}
	return value
}

func adminNullableTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return database.FormatTime(value)
}

// AdminByExternalIdentity matches the immutable provider subject, never a username or email.
func (s *Store) AdminByExternalIdentity(ctx context.Context, source, externalID string) (Admin, error) {
	if source == "" || source == "local" || externalID == "" {
		return Admin{}, ErrNotFound
	}
	var a Admin
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		a, scanErr = scanAdmin(row.Scan)
		return scanErr
	}, `SELECT `+adminColumns+` FROM admins WHERE source = ? AND external_id = ?`, source, externalID)
	return a, notFound(err)
}

// UpdateAdminPassword replaces an administrator's Argon2id hash and revokes
// every browser session except an optional authenticated current session.
func (s *Store) UpdateAdminPassword(ctx context.Context, adminID int64, hash string, historyCount int, keepSessionHash ...string) error {
	if historyCount < 0 {
		historyCount = 0
	}
	changedAt := now()
	if err := database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		var oldHash string
		if err := tx.QueryRowContext(ctx, `SELECT password_hash FROM admins WHERE id = ?`, adminID).Scan(&oldHash); err != nil {
			return notFound(err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE admins SET password_hash = ?, password_changed_at = ?, must_change_pw = 0, updated_at = ? WHERE id = ?`,
			hash, database.FormatTime(changedAt), database.FormatTime(changedAt), adminID); err != nil {
			return err
		}
		if historyCount == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO password_history (account_kind, account_id, hash, created_at) VALUES ('admin', ?, ?, ?)`, adminID, oldHash, changedAt.Unix()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM password_history WHERE account_kind = 'admin' AND account_id = ? AND id NOT IN (
			SELECT id FROM password_history WHERE account_kind = 'admin' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?
		)`, adminID, adminID, historyCount)
		return err
	}); err != nil {
		return err
	}
	if len(keepSessionHash) > 0 && keepSessionHash[0] != "" {
		_, err := s.RevokeOtherAdminSessions(ctx, adminID, keepSessionHash[0])
		return err
	}
	return s.DeleteAdminSessions(ctx, adminID)
}

// RehashAdminPassword upgrades a verified password without changing its age,
// recording it as history, or revoking the session being created.
func (s *Store) RehashAdminPassword(ctx context.Context, adminID int64, previousHash, hash string) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE admins SET password_hash = ?, updated_at = ? WHERE id = ? AND password_hash = ?`,
		hash, database.FormatTime(now()), adminID, previousHash)
	if err != nil {
		return err
	}
	_, err = result.RowsAffected()
	return err
}

// RequirePasswordChange marks the account itself so every credential for
// this administrator observes the same forced-change restriction.
func (s *Store) RequirePasswordChange(ctx context.Context, adminID int64) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE admins SET must_change_pw = 1, updated_at = ? WHERE id = ?`, database.FormatTime(now()), adminID)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) PasswordHistory(ctx context.Context, adminID int64, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT hash FROM password_history WHERE account_kind = 'admin' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?`, adminID, limit)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var hashes []string
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return nil, err
		}
		hashes = append(hashes, hash)
	}
	return hashes, rows.Err()
}

// AdminByID reads one admin by primary key.
func (s *Store) AdminByID(ctx context.Context, id int64) (Admin, error) {
	var a Admin
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			a, scanErr = scanAdmin(row.Scan)
			return scanErr
		},
		`SELECT `+adminColumns+` FROM admins WHERE id = ?`, id)
	return a, notFound(err)
}

// PrimaryAdmin resolves the earliest created server admin, which is the
// non-deletable first account in PART 17 and the account restored setup must
// re-authenticate as.
func (s *Store) PrimaryAdmin(ctx context.Context) (Admin, error) {
	var a Admin
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			a, scanErr = scanAdmin(row.Scan)
			return scanErr
		}, `SELECT `+adminColumns+` FROM admins ORDER BY id LIMIT 1`)
	return a, notFound(err)
}

// AdminByUsername reads one admin by username.
func (s *Store) AdminByUsername(ctx context.Context, username string) (Admin, error) {
	var a Admin
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			a, scanErr = scanAdmin(row.Scan)
			return scanErr
		},
		`SELECT `+adminColumns+` FROM admins WHERE username = ?`, username)
	return a, notFound(err)
}

// CountAdmins returns the total number of Server Admin accounts. The
// setup wizard uses it to decide whether first-run setup is still
// pending: any count greater than zero means setup already happened.
func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&n) },
		`SELECT COUNT(*) FROM admins`)
	return n, err
}

// EnabledAdminIDs returns internal account identifiers for notification
// delivery. Public handlers must never expose this inventory.
func (s *Store) EnabledAdminIDs(ctx context.Context) ([]int64, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT id FROM admins WHERE disabled = 0 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	ids := make([]int64, 0)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// AdminPreferences returns an administrator's appearance settings,
// creating the default row on first read.
func (s *Store) AdminPreferences(ctx context.Context, adminID int64) (Preferences, error) {
	if adminID <= 0 {
		return Preferences{}, ErrNotFound
	}
	prefs, err := s.readAdminPreferences(ctx, adminID)
	if err == nil || !errors.Is(err, ErrNotFound) {
		return prefs, err
	}
	_, err = database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO admin_preferences (admin_id) VALUES (?)`, adminID)
	if err != nil && !isUniqueViolation(err) {
		return Preferences{}, err
	}
	return s.readAdminPreferences(ctx, adminID)
}

func (s *Store) readAdminPreferences(ctx context.Context, adminID int64) (Preferences, error) {
	var prefs Preferences
	var reduceMotion int
	var updated any
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error {
			return row.Scan(&prefs.AdminID, &prefs.Theme, &prefs.FontSize,
				&reduceMotion, &prefs.DateFormat, &prefs.TimeFormat, &updated)
		}, `SELECT admin_id, theme, font_size, reduce_motion, date_format,
			time_format, updated_at FROM admin_preferences WHERE admin_id = ?`, adminID)
	prefs.ReduceMotion = reduceMotion != 0
	prefs.UpdatedAt = database.ScanTime(updated)
	return prefs, notFound(err)
}

// AdminNotificationPreferences returns the raw preference document for one administrator.
func (s *Store) AdminNotificationPreferences(ctx context.Context, adminID int64) ([]byte, error) {
	if adminID <= 0 {
		return nil, ErrNotFound
	}
	if _, err := s.AdminPreferences(ctx, adminID); err != nil {
		return nil, err
	}
	var raw string
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&raw) },
		`SELECT notifications FROM admin_preferences WHERE admin_id = ?`, adminID)
	if err != nil {
		return nil, notFound(err)
	}
	return []byte(raw), nil
}

// SaveAdminNotificationPreferences stores one administrator's optional event choices.
func (s *Store) SaveAdminNotificationPreferences(ctx context.Context, adminID int64, raw []byte) error {
	if adminID <= 0 {
		return ErrNotFound
	}
	if _, err := s.AdminPreferences(ctx, adminID); err != nil {
		return err
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE admin_preferences SET notifications = ?, updated_at = ? WHERE admin_id = ?`,
		string(raw), database.FormatTime(now()), adminID)
	return affected(result, err)
}

// SaveAdminPreferences updates only the caller's own appearance row.
func (s *Store) SaveAdminPreferences(ctx context.Context, prefs Preferences) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE admin_preferences SET theme = ?, font_size = ?, reduce_motion = ?,
			date_format = ?, time_format = ?, updated_at = ? WHERE admin_id = ?`,
		prefs.Theme, prefs.FontSize, boolInt(prefs.ReduceMotion), prefs.DateFormat,
		prefs.TimeFormat, database.FormatTime(now()), prefs.AdminID)
	return affected(result, err)
}

// RecordLoginSuccess stamps the login time and clears this admin's PART 11
// per-account lockout counters and rolling failure history.
func (s *Store) RecordLoginSuccess(ctx context.Context, adminID int64) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE admins SET failed_logins = 0, locked_until = NULL, permanent_locked = 0,
			last_login_at = ?, updated_at = ? WHERE id = ?`,
		database.FormatTime(now()), database.FormatTime(now()), adminID)
	if err := affected(res, err); err != nil {
		return err
	}
	return serverstore.New(s.db).ClearAccountLoginFailures(ctx, serverstore.AccountAdmin, adminID, now())
}

// affected turns a write that matched no row into ErrNotFound.
func affected(res sql.Result, err error) error {
	if err != nil {
		if isUniqueViolation(err) {
			return ErrConflict
		}
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// sessionColumns is the column list shared by every session read.
const sessionColumns = `id, session_hash, admin_id, ip_address, user_agent,
	two_factor_ok, source, idp_sid, idp_sub, created_at, last_active_at, expires_at`

// scanSession reads one row in sessionColumns order.
func scanSession(scan func(...any) error) (Session, error) {
	var (
		sess                     Session
		twoFactor                int
		created, lastActive, exp any
	)
	err := scan(&sess.ID, &sess.Hash, &sess.AdminID, &sess.IP, &sess.UserAgent,
		&twoFactor, &sess.Source, &sess.IDPSID, &sess.IDPSub, &created, &lastActive, &exp)
	if err != nil {
		return Session{}, err
	}
	sess.TwoFactorOK = twoFactor != 0
	sess.CreatedAt = database.ScanTime(created)
	sess.LastActive = database.ScanTime(lastActive)
	sess.ExpiresAt = database.ScanTime(exp)
	return sess, nil
}

func adminSessionSource(source string) string {
	if source == "" {
		return "local"
	}
	return source
}

// CreateSession stores a session keyed by the hash of the identifier
// handed to the browser. The identifier itself is never persisted, so a
// database read cannot be replayed as a logged-in browser.
func (s *Store) CreateSession(ctx context.Context, sess Session) (Session, error) {
	ts := now()
	res, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite,
		`INSERT INTO admin_sessions (session_hash, admin_id, ip_address,
			user_agent, two_factor_ok, source, idp_sid, idp_sub, created_at, last_active_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.Hash, sess.AdminID, sess.IP, sess.UserAgent,
		boolInt(sess.TwoFactorOK), adminSessionSource(sess.Source), sess.IDPSID, sess.IDPSub, database.FormatTime(ts),
		database.FormatTime(ts), database.FormatTime(sess.ExpiresAt))
	if err != nil {
		return Session{}, err
	}
	if id, idErr := res.LastInsertId(); idErr == nil {
		sess.ID = id
	}
	sess.CreatedAt = ts
	sess.LastActive = ts
	return sess, nil
}

// SessionByHash reads a session by the hash of its identifier.
func (s *Store) SessionByHash(ctx context.Context, hash string) (Session, error) {
	var sess Session
	err := database.QueryRowContext(ctx, s.sessionDB, database.TimeoutSimple,
		func(row *sql.Row) error {
			var scanErr error
			sess, scanErr = scanSession(row.Scan)
			return scanErr
		},
		`SELECT `+sessionColumns+` FROM admin_sessions WHERE session_hash = ?`, hash)
	return sess, notFound(err)
}

// ListSessions returns an administrator's active session history for login alerts.
func (s *Store) ListSessions(ctx context.Context, adminID int64) ([]Session, error) {
	rows, cancel, err := database.QueryContext(ctx, s.sessionDB, database.TimeoutSimple,
		`SELECT `+sessionColumns+` FROM admin_sessions WHERE admin_id = ? ORDER BY created_at DESC`, adminID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	sessions := make([]Session, 0)
	for rows.Next() {
		session, scanErr := scanSession(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

// TouchSession stamps the last-active time on a live session.
func (s *Store) TouchSession(ctx context.Context, hash string) error {
	res, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite,
		`UPDATE admin_sessions SET last_active_at = ? WHERE session_hash = ?`,
		database.FormatTime(now()), hash)
	return affected(res, err)
}

// DeleteSession ends one session.
func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	res, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite,
		`DELETE FROM admin_sessions WHERE session_hash = ?`, hash)
	return affected(res, err)
}

// RevokeExternalSessions removes sessions created by one external provider.
func (s *Store) RevokeExternalSessions(ctx context.Context, source string) (int64, error) {
	if source == "" || source == "local" {
		return 0, ErrNotFound
	}
	res, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite,
		`DELETE FROM admin_sessions WHERE source = ?`, source)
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
	query := `DELETE FROM admin_sessions WHERE source = ? AND idp_sid = ?`
	args := []any{source, sid}
	if sid == "" {
		query = `DELETE FROM admin_sessions WHERE source = ? AND idp_sub = ?`
		args = []any{source, sub}
	}
	res, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RevokeOtherAdminSessions removes all sessions except the current successful login.
func (s *Store) RevokeOtherAdminSessions(ctx context.Context, adminID int64, keepHash string) (int64, error) {
	res, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite,
		`DELETE FROM admin_sessions WHERE admin_id = ? AND session_hash <> ?`, adminID, keepHash)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteAdminSessions ends every session belonging to one administrator.
func (s *Store) DeleteAdminSessions(ctx context.Context, adminID int64) error {
	_, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite,
		`DELETE FROM admin_sessions WHERE admin_id = ?`, adminID)
	return err
}

// PurgeExpiredSessions removes sessions past their absolute lifetime and
// reports how many rows went away. The scheduler calls it; nothing
// depends on it having run, because every read also checks the expiry.
func (s *Store) PurgeExpiredSessions(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := database.ExecContext(ctx, s.sessionDB, database.TimeoutWrite,
		`DELETE FROM admin_sessions WHERE expires_at <= ?`,
		database.FormatTime(cutoff.UTC()))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, nil
	}
	return n, nil
}
