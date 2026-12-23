package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/webappsgo/redxt/src/database"
)

type OrgDataZone struct {
	ID             int64           `json:"id"`
	OrgID          int64           `json:"org_id"`
	Dataset        string          `json:"dataset"`
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	Zone           string          `json:"zone"`
	SourceURL      string          `json:"source_url"`
	SourceSettings json.RawMessage `json:"source_settings"`
	Enabled        bool            `json:"enabled"`
	CreatedAt      any             `json:"created_at"`
	UpdatedAt      any             `json:"updated_at"`
}

type OrgDatasetRecord struct {
	ID        int64           `json:"id"`
	OrgID     int64           `json:"org_id"`
	DatasetID int64           `json:"dataset_id"`
	Key       string          `json:"key"`
	Value     string          `json:"value"`
	Metadata  json.RawMessage `json:"metadata"`
	CreatedAt any             `json:"created_at"`
	UpdatedAt any             `json:"updated_at"`
}

const orgDatasetColumns = `id, org_id, dataset, name, description, zone, source_url, source_settings, enabled, created_at, updated_at`
const orgDatasetRecordColumns = `id, org_id, dataset_id, key, value, metadata, created_at, updated_at`

func scanOrgDataZone(scan func(...any) error) (OrgDataZone, error) {
	var item OrgDataZone
	var enabled int
	var sourceSettings []byte
	var created, updated any
	err := scan(&item.ID, &item.OrgID, &item.Dataset, &item.Name, &item.Description, &item.Zone, &item.SourceURL, &sourceSettings, &enabled, &created, &updated)
	item.SourceSettings = json.RawMessage(sourceSettings)
	item.Enabled, item.CreatedAt, item.UpdatedAt = enabled != 0, database.ScanTime(created), database.ScanTime(updated)
	return item, err
}

func scanOrgDatasetRecord(scan func(...any) error) (OrgDatasetRecord, error) {
	var item OrgDatasetRecord
	var metadata []byte
	var created, updated any
	err := scan(&item.ID, &item.OrgID, &item.DatasetID, &item.Key, &item.Value, &metadata, &created, &updated)
	item.Metadata = json.RawMessage(metadata)
	item.CreatedAt, item.UpdatedAt = database.ScanTime(created), database.ScanTime(updated)
	return item, err
}

func (s *Store) OrgDataZones(ctx context.Context, orgID int64, limit, offset int) ([]OrgDataZone, int, error) {
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&total) }, `SELECT COUNT(*) FROM org_data_zones WHERE org_id = ?`, orgID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex, `SELECT `+orgDatasetColumns+` FROM org_data_zones WHERE org_id = ? ORDER BY dataset, id LIMIT ? OFFSET ?`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgDataZone, 0)
	for rows.Next() {
		item, e := scanOrgDataZone(rows.Scan)
		if e != nil {
			return nil, 0, e
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (s *Store) OrgDataZoneByID(ctx context.Context, orgID, id int64) (OrgDataZone, error) {
	var item OrgDataZone
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { var e error; item, e = scanOrgDataZone(row.Scan); return e }, `SELECT `+orgDatasetColumns+` FROM org_data_zones WHERE org_id = ? AND id = ?`, orgID, id)
	return item, notFound(err)
}

func (s *Store) OrgDataZoneByDataset(ctx context.Context, orgID int64, dataset string) (OrgDataZone, error) {
	var item OrgDataZone
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanOrgDataZone(row.Scan)
		return scanErr
	}, `SELECT `+orgDatasetColumns+` FROM org_data_zones WHERE org_id = ? AND dataset = ? AND enabled = 1`, orgID, dataset)
	return item, notFound(err)
}

// PublicOrgDataZoneByDataset resolves a dataset only when its enabled public
// slug has one unambiguous organization owner.
func (s *Store) PublicOrgDataZoneByDataset(ctx context.Context, dataset string) (OrgDataZone, error) {
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutSimple,
		`SELECT `+orgDatasetColumns+` FROM org_data_zones WHERE dataset = ? AND enabled = 1 ORDER BY org_id LIMIT 2`, dataset)
	if err != nil {
		return OrgDataZone{}, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return OrgDataZone{}, err
		}
		return OrgDataZone{}, ErrNotFound
	}
	item, err := scanOrgDataZone(rows.Scan)
	if err != nil {
		return OrgDataZone{}, err
	}
	if rows.Next() {
		return OrgDataZone{}, ErrNotFound
	}
	if err = rows.Err(); err != nil {
		return OrgDataZone{}, err
	}
	return item, nil
}

func (s *Store) CreateOrgDataZone(ctx context.Context, item OrgDataZone) (OrgDataZone, error) {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, `INSERT INTO org_data_zones (org_id,dataset,name,description,zone,source_url,source_settings,enabled,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`, item.OrgID, item.Dataset, item.Name, item.Description, item.Zone, item.SourceURL, string(item.SourceSettings), boolInt(item.Enabled), database.FormatTime(now()), database.FormatTime(now()))
	if isUniqueViolation(err) {
		return OrgDataZone{}, ErrConflict
	}
	if err != nil {
		return OrgDataZone{}, err
	}
	item.ID, err = res.LastInsertId()
	if err != nil {
		return OrgDataZone{}, err
	}
	return s.OrgDataZoneByID(ctx, item.OrgID, item.ID)
}

func (s *Store) UpdateOrgDataZone(ctx context.Context, item OrgDataZone) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, `UPDATE org_data_zones SET dataset=?,name=?,description=?,zone=?,source_url=?,source_settings=?,enabled=?,updated_at=? WHERE org_id=? AND id=?`, item.Dataset, item.Name, item.Description, item.Zone, item.SourceURL, string(item.SourceSettings), boolInt(item.Enabled), database.FormatTime(now()), item.OrgID, item.ID)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return affected(res, err)
}

func (s *Store) DeleteOrgDataZone(ctx context.Context, orgID, id int64) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, `DELETE FROM org_data_zones WHERE org_id=? AND id=?`, orgID, id)
	return affected(res, err)
}

func (s *Store) OrgDatasetRecords(ctx context.Context, orgID, datasetID int64, limit, offset int) ([]OrgDatasetRecord, int, error) {
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { return row.Scan(&total) }, `SELECT COUNT(*) FROM org_dataset_records WHERE org_id = ? AND dataset_id = ?`, orgID, datasetID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex, `SELECT `+orgDatasetRecordColumns+` FROM org_dataset_records WHERE org_id=? AND dataset_id=? ORDER BY key,id LIMIT ? OFFSET ?`, orgID, datasetID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgDatasetRecord, 0)
	for rows.Next() {
		item, e := scanOrgDatasetRecord(rows.Scan)
		if e != nil {
			return nil, 0, e
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (s *Store) OrgDatasetRecordByID(ctx context.Context, orgID, datasetID, id int64) (OrgDatasetRecord, error) {
	var item OrgDatasetRecord
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error { var e error; item, e = scanOrgDatasetRecord(row.Scan); return e }, `SELECT `+orgDatasetRecordColumns+` FROM org_dataset_records WHERE org_id=? AND dataset_id=? AND id=?`, orgID, datasetID, id)
	return item, notFound(err)
}

func (s *Store) OrgDatasetRecordByKey(ctx context.Context, orgID, datasetID int64, key string) (OrgDatasetRecord, error) {
	var item OrgDatasetRecord
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanOrgDatasetRecord(row.Scan)
		return scanErr
	}, `SELECT `+orgDatasetRecordColumns+` FROM org_dataset_records WHERE org_id = ? AND dataset_id = ? AND key = ?`, orgID, datasetID, key)
	return item, notFound(err)
}

func (s *Store) SearchOrgDatasetRecords(ctx context.Context, orgID, datasetID int64, query string, limit, offset int) ([]OrgDatasetRecord, int, error) {
	return s.SearchOrgDatasetRecordsExcluding(ctx, orgID, datasetID, query, limit, offset, nil)
}

// SearchOrgDatasetRecordsExcluding applies immutable record-ID exclusions
// before pagination so hidden records do not leak through totals or offsets.
func (s *Store) SearchOrgDatasetRecordsExcluding(ctx context.Context, orgID, datasetID int64, query string, limit, offset int, excluded []int64) ([]OrgDatasetRecord, int, error) {
	if limit < 1 || limit > 200 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	escaped := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(query)
	pattern := "%" + escaped + "%"
	where := `org_id = ? AND dataset_id = ? AND (key LIKE ? ESCAPE '!' OR value LIKE ? ESCAPE '!')`
	args := []any{orgID, datasetID, pattern, pattern}
	if len(excluded) > 0 {
		placeholders := make([]string, 0, len(excluded))
		seen := make(map[int64]struct{}, len(excluded))
		for _, id := range excluded {
			if id <= 0 {
				continue
			}
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			placeholders = append(placeholders, "?")
			args = append(args, id)
		}
		if len(placeholders) > 0 {
			where += ` AND id NOT IN (` + strings.Join(placeholders, ",") + `)`
		}
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		return row.Scan(&total)
	}, `SELECT COUNT(*) FROM org_dataset_records WHERE `+where, args...); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex, `SELECT `+orgDatasetRecordColumns+` FROM org_dataset_records WHERE `+where+` ORDER BY key, id LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]OrgDatasetRecord, 0)
	for rows.Next() {
		item, scanErr := scanOrgDatasetRecord(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

func (s *Store) CreateOrgDatasetRecord(ctx context.Context, item OrgDatasetRecord) (OrgDatasetRecord, error) {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, `INSERT INTO org_dataset_records (org_id,dataset_id,key,value,metadata,created_at,updated_at) VALUES (?,?,?,?,?,?,?)`, item.OrgID, item.DatasetID, item.Key, item.Value, string(item.Metadata), database.FormatTime(now()), database.FormatTime(now()))
	if isUniqueViolation(err) {
		return OrgDatasetRecord{}, ErrConflict
	}
	if err != nil {
		return OrgDatasetRecord{}, err
	}
	item.ID, err = res.LastInsertId()
	if err != nil {
		return OrgDatasetRecord{}, err
	}
	return s.OrgDatasetRecordByID(ctx, item.OrgID, item.DatasetID, item.ID)
}

func (s *Store) UpdateOrgDatasetRecord(ctx context.Context, item OrgDatasetRecord) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, `UPDATE org_dataset_records SET key=?,value=?,metadata=?,updated_at=? WHERE org_id=? AND dataset_id=? AND id=?`, item.Key, item.Value, string(item.Metadata), database.FormatTime(now()), item.OrgID, item.DatasetID, item.ID)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return affected(res, err)
}

func (s *Store) DeleteOrgDatasetRecord(ctx context.Context, orgID, datasetID, id int64) error {
	res, err := database.ExecContext(ctx, s.db, database.TimeoutWrite, `DELETE FROM org_dataset_records WHERE org_id=? AND dataset_id=? AND id=?`, orgID, datasetID, id)
	return affected(res, err)
}
