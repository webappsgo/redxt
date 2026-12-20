package startup

import (
	"context"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func loadIPBlockEntries(ctx context.Context, db *database.DB) ([]middleware.IPBlockEntry, error) {
	if db == nil {
		return nil, nil
	}
	rows, cancel, err := database.QueryContext(ctx, db, database.TimeoutSimple,
		`SELECT cidr, expires_at FROM ip_blocks`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	entries := make([]middleware.IPBlockEntry, 0)
	for rows.Next() {
		var entry middleware.IPBlockEntry
		var expiresAt any
		if err := rows.Scan(&entry.CIDR, &expiresAt); err != nil {
			return nil, err
		}
		if expiresAt != nil {
			expires := database.ScanTime(expiresAt)
			entry.ExpiresAt = &expires
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}
