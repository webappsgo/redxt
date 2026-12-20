package store

import (
	"context"
	"database/sql"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

const EventZoneTransferNotify = "dns.zone_transfer_notify"

// ListOrgZoneTransferAudit returns NOTIFY history for one zone in one org.
func (s *Store) ListOrgZoneTransferAudit(ctx context.Context, orgID, zoneID int64, limit int) ([]model.AuditEntry, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT id, org_id, event, actor_type, actor_id, target_id, details, created_at
		 FROM organization_audit
		 WHERE org_id = ? AND event = ? AND target_id = ?
		 ORDER BY id DESC LIMIT ?`, orgID, EventZoneTransferNotify, zoneID, limit)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()

	entries := make([]model.AuditEntry, 0)
	for rows.Next() {
		var entry model.AuditEntry
		var actor, target sql.NullInt64
		var createdAt any
		if err := rows.Scan(&entry.ID, &entry.SubjectID, &entry.Event, &entry.ActorType,
			&actor, &target, &entry.Details, &createdAt); err != nil {
			return nil, err
		}
		entry.ActorID, entry.TargetID = scanInt(actor), scanInt(target)
		entry.CreatedAt = database.ScanTime(createdAt)
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}
