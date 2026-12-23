package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/webappsgo/redxt/src/database"
)

var ErrOrgSessionForbidden = errors.New("store: organization session action forbidden")

// OrgSession is the redacted organization-facing view of a live user session.
type OrgSession struct {
	ID         string
	UserID     int64
	Username   string
	CreatedAt  time.Time
	LastSeenAt time.Time
	IP         string
	UserAgent  string
}

// ListOrgSessions returns only unexpired sessions held by organization members.
func (s *Store) ListOrgSessions(ctx context.Context, orgID int64, limit, offset int) ([]OrgSession, int, error) {
	nowUnix := time.Now().UTC().Unix()
	var total int
	err := database.QueryRowContext(ctx, s.db, database.TimeoutReport, func(row *sql.Row) error {
		return row.Scan(&total)
	}, `SELECT COUNT(*) FROM user_sessions s
		JOIN organization_members m ON m.user_id = s.user_id
		WHERE m.org_id = ? AND s.expires_at > ?`, orgID, nowUnix)
	if err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutReport,
		`SELECT s.id, s.user_id, u.username, s.created_at,
			s.last_active, s.ip_address, s.user_agent
			FROM user_sessions s
			JOIN organization_members m ON m.user_id = s.user_id
			JOIN users u ON u.id = s.user_id
			WHERE m.org_id = ? AND s.expires_at > ?
			ORDER BY s.last_active DESC, s.id DESC LIMIT ? OFFSET ?`, orgID, nowUnix, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgSession, 0)
	for rows.Next() {
		var item OrgSession
		var createdAt, lastActive any
		if err := rows.Scan(&item.ID, &item.UserID, &item.Username, &createdAt,
			&lastActive, &item.IP, &item.UserAgent); err != nil {
			return nil, 0, err
		}
		item.CreatedAt = database.ScanTime(createdAt)
		item.LastSeenAt = database.ScanTime(lastActive)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

// RevokeOrgSession ends one matching live session, rechecking the actor's
// organization role and owner protection in the same database transaction.
func (s *Store) RevokeOrgSession(ctx context.Context, orgID, actorID int64, sessionID string) error {
	if orgID < 1 || actorID < 1 || sessionID == "" {
		return ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	nowUnix := time.Now().UTC().Unix()
	var hash string
	var targetID, ownerID int64
	err = tx.QueryRowContext(ctx, `SELECT s.token_hash, target.user_id, o.owner_id
		FROM user_sessions s
		JOIN organization_members target ON target.user_id = s.user_id
		JOIN organizations o ON o.id = target.org_id
		WHERE target.org_id = ? AND s.expires_at > ?
		AND s.id = ?`, orgID, nowUnix, sessionID).Scan(&hash, &targetID, &ownerID)
	if errors.Is(err, sql.ErrNoRows) || database.IsNotFound(err) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if targetID == ownerID {
		var actorRole string
		if err := tx.QueryRowContext(ctx, `SELECT role FROM organization_members WHERE org_id = ? AND user_id = ?`, orgID, actorID).Scan(&actorRole); err != nil {
			return ErrNotFound
		}
		if actorRole != "owner" {
			return ErrOrgSessionForbidden
		}
	}
	var matches int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_sessions s
		JOIN organization_members target ON target.user_id = s.user_id
		WHERE target.org_id = ? AND s.expires_at > ?
		AND s.id = ?`, orgID, nowUnix, sessionID).Scan(&matches); err != nil {
		return err
	}
	if matches != 1 {
		return ErrNotFound
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM user_sessions
		WHERE token_hash = ? AND user_id IN (
			SELECT target.user_id FROM organization_members target
			JOIN organizations o ON o.id = target.org_id
			JOIN organization_members actor ON actor.org_id = target.org_id
			WHERE target.org_id = ? AND actor.user_id = ?
			AND actor.role IN ('owner', 'admin')
			AND (actor.role = 'owner' OR target.user_id <> o.owner_id)
		)`, hash, orgID, actorID)
	if err != nil {
		return err
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if deleted != 1 {
		return ErrNotFound
	}
	return tx.Commit()
}
