package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

const (
	AccountUser  = "user"
	AccountAdmin = "admin"
)

var ErrInvalidAccountKind = errors.New("store: invalid account kind")

type LockoutPolicy struct {
	SoftAttempts      int
	SoftWindow        time.Duration
	SoftDuration      time.Duration
	HardAttempts      int
	HardWindow        time.Duration
	HardDuration      time.Duration
	PermanentAttempts int
	PermanentWindow   time.Duration
}

type LockedAccount struct {
	Kind        string    `json:"kind"`
	ID          int64     `json:"id"`
	LockedUntil time.Time `json:"locked_until,omitempty"`
	Permanent   bool      `json:"permanent"`
}

type LockoutEvent struct {
	Name      string
	Attempts  int
	Duration  time.Duration
	Permanent bool
}

func (s *Store) RecordAccountLoginFailure(ctx context.Context, kind string, id int64, policy LockoutPolicy, now time.Time) error {
	_, err := s.RecordAccountLoginFailureEvent(ctx, kind, id, policy, now)
	return err
}

func (s *Store) RecordAccountLoginFailureEvent(ctx context.Context, kind string, id int64, policy LockoutPolicy, now time.Time) (LockoutEvent, error) {
	table, err := accountTable(kind)
	if err != nil {
		return LockoutEvent{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC().Truncate(time.Second)
	var event LockoutEvent
	err = database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO account_login_failures (account_kind, account_id, failed_at) VALUES (?, ?, ?)`,
			kind, id, database.FormatTime(now)); err != nil {
			return err
		}
		countSince := func(window time.Duration) (int, error) {
			if window <= 0 {
				return 0, fmt.Errorf("account lockout window must be positive")
			}
			var count int
			err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM account_login_failures WHERE account_kind = ? AND account_id = ? AND failed_at >= ?`,
				kind, id, database.FormatTime(now.Add(-window))).Scan(&count)
			return count, err
		}
		soft, err := countSince(policy.SoftWindow)
		if err != nil {
			return err
		}
		hard, err := countSince(policy.HardWindow)
		if err != nil {
			return err
		}
		permanent, err := countSince(policy.PermanentWindow)
		if err != nil {
			return err
		}
		failures, err := countSince(policy.PermanentWindow)
		if err != nil {
			return err
		}
		lockedUntil := any(nil)
		permanentLock := 0
		switch {
		case policy.PermanentAttempts > 0 && permanent >= policy.PermanentAttempts:
			permanentLock = 1
			event = LockoutEvent{Name: "security.account_locked", Attempts: permanent, Permanent: true}
		case policy.HardAttempts > 0 && hard >= policy.HardAttempts:
			lockedUntil = database.FormatTime(now.Add(policy.HardDuration))
			event = LockoutEvent{Name: "security.account_hard_locked", Attempts: hard, Duration: policy.HardDuration}
		case policy.SoftAttempts > 0 && soft >= policy.SoftAttempts:
			lockedUntil = database.FormatTime(now.Add(policy.SoftDuration))
			event = LockoutEvent{Name: "security.account_soft_locked", Attempts: soft, Duration: policy.SoftDuration}
		}
		result, err := tx.ExecContext(ctx,
			`UPDATE `+table+` SET failed_logins = ?, locked_until = ?, permanent_locked = ?, updated_at = ? WHERE id = ?`,
			failures, lockedUntil, permanentLock, database.FormatTime(now), id)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated == 0 {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx,
			`DELETE FROM account_login_failures WHERE account_kind = ? AND account_id = ? AND failed_at < ?`,
			kind, id, database.FormatTime(now.Add(-policy.PermanentWindow)))
		return err
	})
	if err != nil {
		return LockoutEvent{}, err
	}
	return event, nil
}

func (s *Store) ClearAccountLoginFailures(ctx context.Context, kind string, id int64, now time.Time) error {
	table, err := accountTable(kind)
	if err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE `+table+` SET failed_logins = 0, locked_until = NULL, permanent_locked = 0, updated_at = ? WHERE id = ?`,
			database.FormatTime(now), id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM account_login_failures WHERE account_kind = ? AND account_id = ?`, kind, id)
		return err
	})
}

func (s *Store) ListLockedAccounts(ctx context.Context, now time.Time) ([]LockedAccount, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT 'user', id, locked_until, permanent_locked FROM users WHERE permanent_locked = 1 OR locked_until > ?
		 UNION ALL
		 SELECT 'admin', id, locked_until, permanent_locked FROM admins WHERE permanent_locked = 1 OR locked_until > ?
		 ORDER BY 1, 2`, database.FormatTime(now), database.FormatTime(now))
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	accounts := make([]LockedAccount, 0)
	for rows.Next() {
		var account LockedAccount
		var lockedUntil any
		var permanent int
		if err := rows.Scan(&account.Kind, &account.ID, &lockedUntil, &permanent); err != nil {
			return nil, err
		}
		account.LockedUntil = database.ScanTime(lockedUntil)
		account.Permanent = permanent != 0
		accounts = append(accounts, account)
	}
	return accounts, rows.Err()
}

// ListLockedAccountsPage returns one bounded page of active account locks and its total.
func (s *Store) ListLockedAccountsPage(ctx context.Context, now time.Time, limit, offset int) ([]LockedAccount, int, error) {
	if limit < 1 || offset < 0 {
		return nil, 0, errors.New("store: invalid locked-account page")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	stamp := database.FormatTime(now)
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM (
			SELECT id FROM users WHERE permanent_locked = 1 OR locked_until > ?
			UNION ALL
			SELECT id FROM admins WHERE permanent_locked = 1 OR locked_until > ?
		)`, stamp, stamp); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT 'user', id, locked_until, permanent_locked FROM users WHERE permanent_locked = 1 OR locked_until > ?
		 UNION ALL
		 SELECT 'admin', id, locked_until, permanent_locked FROM admins WHERE permanent_locked = 1 OR locked_until > ?
		 ORDER BY 1, 2 LIMIT ? OFFSET ?`, stamp, stamp, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	accounts := make([]LockedAccount, 0, limit)
	for rows.Next() {
		var account LockedAccount
		var lockedUntil any
		var permanent int
		if err := rows.Scan(&account.Kind, &account.ID, &lockedUntil, &permanent); err != nil {
			return nil, 0, err
		}
		account.LockedUntil = database.ScanTime(lockedUntil)
		account.Permanent = permanent != 0
		accounts = append(accounts, account)
	}
	return accounts, total, rows.Err()
}

func (s *Store) UnlockAccount(ctx context.Context, kind string, id int64, now time.Time) error {
	table, err := accountTable(kind)
	if err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE `+table+` SET failed_logins = 0, locked_until = NULL, permanent_locked = 0, updated_at = ? WHERE id = ?`,
			database.FormatTime(now), id)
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
		_, err = tx.ExecContext(ctx, `DELETE FROM account_login_failures WHERE account_kind = ? AND account_id = ?`, kind, id)
		return err
	})
}

func accountTable(kind string) (string, error) {
	switch kind {
	case AccountUser:
		return "users", nil
	case AccountAdmin:
		return "admins", nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidAccountKind, kind)
	}
}
