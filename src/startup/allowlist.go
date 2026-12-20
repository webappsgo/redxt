package startup

import (
	"context"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
)

func loadAllowlistEntries(ctx context.Context, db *database.DB, configured []config.AllowlistEntry) ([]config.AllowlistEntry, error) {
	entries := append([]config.AllowlistEntry(nil), configured...)
	if db == nil {
		return entries, nil
	}
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		seen[entry.CIDR] = struct{}{}
	}
	rows, cancel, err := database.QueryContext(ctx, db, database.TimeoutSimple,
		`SELECT cidr, description, added_by, added_at FROM allowlist_entries ORDER BY cidr`)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var entry config.AllowlistEntry
		var addedAt any
		if err := rows.Scan(&entry.CIDR, &entry.Description, &entry.AddedBy, &addedAt); err != nil {
			return nil, err
		}
		entry.AddedAt = database.ScanTime(addedAt)
		if _, exists := seen[entry.CIDR]; exists {
			continue
		}
		seen[entry.CIDR] = struct{}{}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}
