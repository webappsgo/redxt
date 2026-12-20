package store

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

// OrgZoneBindFile is a stable path and canonical BIND snapshot for Git export.
type OrgZoneBindFile struct {
	Path    string
	Content string
}

var gitZoneFilenamePattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)

// OrgZoneBindFiles returns canonical files for active zones in one org.
func (s *Store) OrgZoneBindFiles(ctx context.Context, orgID int64) ([]OrgZoneBindFile, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT `+zoneColumns+` FROM zones WHERE org_id = ? AND status = 'active' ORDER BY name, id`, orgID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	zones := make([]model.Zone, 0)
	for rows.Next() {
		zone, scanErr := scanZone(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		zones = append(zones, zone)
	}
	rowsErr := rows.Err()
	_ = rows.Close()
	cancel()
	if rowsErr != nil {
		return nil, rowsErr
	}
	files := make([]OrgZoneBindFile, 0, len(zones))
	seen := make(map[string]struct{}, len(zones))
	for _, zone := range zones {
		filename := strings.TrimSuffix(strings.ToLower(zone.Name), ".")
		if !gitZoneFilenamePattern.MatchString(filename) || filepath.Base(filename) != filename || strings.Contains(filename, "..") {
			return nil, fmt.Errorf("store: zone name cannot be represented safely as a file name")
		}
		if _, duplicate := seen[filename]; duplicate {
			return nil, fmt.Errorf("store: organization zones collide after filename normalization")
		}
		seen[filename] = struct{}{}
		recordRows, recordCancel, queryErr := database.QueryContext(ctx, s.db, database.TimeoutComplex,
			`SELECT `+recordColumns+` FROM records r JOIN zones z ON z.id = r.zone_id
			 WHERE z.org_id = ? AND z.id = ? ORDER BY r.name, r.type, r.id`, orgID, zone.ID)
		if queryErr != nil {
			return nil, queryErr
		}
		records := make([]model.Record, 0)
		for recordRows.Next() {
			record, e := scanRecord(recordRows.Scan)
			if e != nil {
				_ = recordRows.Close()
				recordCancel()
				return nil, e
			}
			records = append(records, record)
		}
		rowsErr := recordRows.Err()
		_ = recordRows.Close()
		recordCancel()
		if rowsErr != nil {
			return nil, rowsErr
		}
		files = append(files, OrgZoneBindFile{Path: filename + ".zone", Content: renderZoneMasterFile(zone, records)})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return files, nil
}
