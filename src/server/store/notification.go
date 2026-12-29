package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/logging"
	"github.com/webappsgo/redxt/src/server/model"
)

const notificationLimit = 100

type notificationOwner struct {
	table  string
	column string
}

func notificationTable(ownerType string) (notificationOwner, error) {
	switch ownerType {
	case AccountAdmin:
		return notificationOwner{table: "admin_notifications", column: "admin_id"}, nil
	case AccountUser:
		return notificationOwner{table: "user_notifications", column: "user_id"}, nil
	default:
		return notificationOwner{}, errors.New("store: invalid notification owner type")
	}
}

func validNotification(n model.Notification) bool {
	if n.OwnerID <= 0 || strings.TrimSpace(n.Title) == "" || len(n.Title) > 200 || len(n.Body) > 2000 || len(n.Link) > 2048 || !ValidNotificationLink(n.Link) {
		return false
	}
	switch n.Level {
	case "success", "info", "warning", "error", "security":
		return true
	default:
		return false
	}
}

// ValidNotificationLink accepts an optional same-origin path without URL authority or control characters.
func ValidNotificationLink(link string) bool {
	if link == "" {
		return true
	}
	parsed, err := url.Parse(link)
	return err == nil && parsed.Scheme == "" && parsed.Host == "" && strings.HasPrefix(parsed.Path, "/") && !strings.HasPrefix(parsed.Path, "//") && !strings.Contains(link, "\\") && strings.IndexFunc(link, unicode.IsControl) < 0
}

// CreateNotification persists one owner-scoped notification, then enforces
// the documented retention window and 100-row per-owner ceiling.
func (s *Store) CreateNotification(ctx context.Context, ownerType string, n model.Notification, retentionDays int) (model.Notification, error) {
	owner, err := notificationTable(ownerType)
	if err != nil || !validNotification(n) || retentionDays < 1 || retentionDays > 3650 {
		return model.Notification{}, errors.New("store: invalid notification")
	}
	publicIDs, err := notificationHasPublicIDs(ctx, s.db, owner.table)
	if err != nil {
		return model.Notification{}, err
	}
	n.ID = "notif_" + logging.NewULID()
	n.CreatedAt = now()
	cutoff := n.CreatedAt.Add(-time.Duration(retentionDays) * 24 * time.Hour)
	query := fmt.Sprintf("DELETE FROM %s WHERE %s = ? AND created_at < ?", owner.table, owner.column)
	insert := fmt.Sprintf(`INSERT INTO %s (id, %s, level, title, body, link, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, owner.table, owner.column)
	insertArgs := []any{n.ID, n.OwnerID, n.Level, n.Title, n.Body, n.Link, database.FormatTime(n.CreatedAt)}
	if publicIDs {
		insert = fmt.Sprintf(`INSERT INTO %s (public_id, %s, level, title, body, link, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, owner.table, owner.column)
		insertArgs = []any{n.ID, n.OwnerID, n.Level, n.Title, n.Body, n.Link, database.FormatTime(n.CreatedAt)}
	}
	prune := fmt.Sprintf(`DELETE FROM %s WHERE %s = ? AND id NOT IN
		(SELECT id FROM %s WHERE %s = ? ORDER BY created_at DESC, id DESC LIMIT ?)`, owner.table, owner.column, owner.table, owner.column)
	err = database.WithTransaction(ctx, s.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, query, n.OwnerID, database.FormatTime(cutoff)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, insert, insertArgs...); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, prune, n.OwnerID, n.OwnerID, notificationLimit)
		return err
	})
	if err != nil {
		return model.Notification{}, err
	}
	return n, nil
}

// ListNotifications returns at most 100 notifications for exactly one owner.
func (s *Store) ListNotifications(ctx context.Context, ownerType string, ownerID int64, unreadOnly bool) ([]model.Notification, error) {
	items, _, err := s.ListNotificationsPage(ctx, ownerType, ownerID, unreadOnly, notificationLimit, 0)
	return items, err
}

// ListNotificationsPage returns a bounded page and total after the unread filter.
func (s *Store) ListNotificationsPage(ctx context.Context, ownerType string, ownerID int64, unreadOnly bool, limit, offset int) ([]model.Notification, int, error) {
	owner, err := notificationTable(ownerType)
	if err != nil || ownerID <= 0 || limit < 1 || offset < 0 {
		return nil, 0, errors.New("store: invalid notification owner or page")
	}
	publicIDs, err := notificationHasPublicIDs(ctx, s.db, owner.table)
	if err != nil {
		return nil, 0, err
	}
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE %s = ?", owner.table, owner.column)
	if unreadOnly {
		countQuery += " AND read_at IS NULL"
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&total) }, countQuery, ownerID); err != nil {
		return nil, 0, err
	}
	idColumn := "id"
	if publicIDs {
		idColumn = "public_id"
	}
	query := fmt.Sprintf(`SELECT %s, %s, level, title, body, link, read_at, created_at
		FROM %s WHERE %s = ?`, idColumn, owner.column, owner.table, owner.column)
	if unreadOnly {
		query += " AND read_at IS NULL"
	}
	query += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple, query, ownerID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	out := make([]model.Notification, 0, limit)
	for rows.Next() {
		var n model.Notification
		var readAt, createdAt any
		if err := rows.Scan(&n.ID, &n.OwnerID, &n.Level, &n.Title, &n.Body, &n.Link, &readAt, &createdAt); err != nil {
			return nil, 0, err
		}
		n.ReadAt = database.ScanTime(readAt)
		n.CreatedAt = database.ScanTime(createdAt)
		n.Read = !n.ReadAt.IsZero()
		out = append(out, n)
	}
	return out, total, rows.Err()
}

// UnreadNotificationCount counts unread notifications for one owner.
func (s *Store) UnreadNotificationCount(ctx context.Context, ownerType string, ownerID int64) (int, error) {
	owner, err := notificationTable(ownerType)
	if err != nil || ownerID <= 0 {
		return 0, errors.New("store: invalid notification owner")
	}
	var count int
	query := fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE %s = ? AND read_at IS NULL", owner.table, owner.column)
	err = database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&count) }, query, ownerID)
	return count, err
}

// MarkNotificationRead changes one notification only when it belongs to ownerID.
func (s *Store) MarkNotificationRead(ctx context.Context, ownerType string, ownerID int64, id string) error {
	owner, err := notificationTable(ownerType)
	if err != nil || ownerID <= 0 || !validNotificationID(id) {
		return errors.New("store: invalid notification")
	}
	publicIDs, err := notificationHasPublicIDs(ctx, s.db, owner.table)
	if err != nil {
		return err
	}
	idColumn := "id"
	if publicIDs {
		idColumn = "public_id"
	}
	query := fmt.Sprintf("UPDATE %s SET read_at = ? WHERE %s = ? AND %s = ? AND read_at IS NULL", owner.table, idColumn, owner.column)
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, query, database.FormatTime(now()), id, ownerID)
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

func validNotificationID(id string) bool {
	if !strings.HasPrefix(id, "notif_") {
		return false
	}
	_, err := logging.ParseULIDTime(strings.TrimPrefix(id, "notif_"))
	return err == nil
}

func notificationHasPublicIDs(ctx context.Context, db *database.DB, table string) (bool, error) {
	rows, err := db.QueryContext(ctx, fmt.Sprintf("SELECT public_id FROM %s WHERE 1 = 0", table))
	if err != nil {
		message := strings.ToLower(err.Error())
		if strings.Contains(message, "no such column") || strings.Contains(message, "unknown column") || strings.Contains(message, "does not exist") {
			return false, nil
		}
		return false, err
	}
	return true, rows.Close()
}

// MarkAllNotificationsRead acknowledges every unread notification for ownerID.
func (s *Store) MarkAllNotificationsRead(ctx context.Context, ownerType string, ownerID int64) error {
	owner, err := notificationTable(ownerType)
	if err != nil || ownerID <= 0 {
		return errors.New("store: invalid notification owner")
	}
	query := fmt.Sprintf("UPDATE %s SET read_at = ? WHERE %s = ? AND read_at IS NULL", owner.table, owner.column)
	_, err = database.ExecContext(ctx, s.db, database.TimeoutWrite, query, database.FormatTime(now()), ownerID)
	return err
}

// ClearNotifications removes only the selected owner's center entries.
func (s *Store) ClearNotifications(ctx context.Context, ownerType string, ownerID int64) error {
	owner, err := notificationTable(ownerType)
	if err != nil || ownerID <= 0 {
		return errors.New("store: invalid notification owner")
	}
	query := fmt.Sprintf("DELETE FROM %s WHERE %s = ?", owner.table, owner.column)
	_, err = database.ExecContext(ctx, s.db, database.TimeoutWrite, query, ownerID)
	return err
}
