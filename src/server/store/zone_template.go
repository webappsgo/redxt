package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/server/model"
)

func scanZoneTemplate(scan func(...any) error) (model.ZoneTemplate, error) {
	var item model.ZoneTemplate
	var variables, records string
	var created any
	if err := scan(&item.ID, &item.OrgID, &item.Name, &item.Description, &variables, &records, &created); err != nil {
		return model.ZoneTemplate{}, err
	}
	if err := json.Unmarshal([]byte(variables), &item.Variables); err != nil {
		return model.ZoneTemplate{}, err
	}
	if err := json.Unmarshal([]byte(records), &item.Records); err != nil {
		return model.ZoneTemplate{}, err
	}
	if item.Variables == nil {
		item.Variables = []model.ZoneTemplateVariable{}
	}
	if item.Records == nil {
		item.Records = []model.ZoneTemplateRecord{}
	}
	item.CreatedAt = database.ScanTime(created)
	return item, nil
}

// ZoneTemplates lists only the templates owned by the requested organization.
func (s *Store) ZoneTemplates(ctx context.Context, orgID int64) ([]model.ZoneTemplate, error) {
	if orgID < 1 {
		return nil, ErrNotFound
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT id, org_id, name, description, variables, body, created_at
		 FROM zone_templates WHERE org_id = ? ORDER BY name, id`, orgID)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]model.ZoneTemplate, 0)
	for rows.Next() {
		item, scanErr := scanZoneTemplate(rows.Scan)
		if scanErr != nil {
			return nil, scanErr
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ZoneTemplatesPage returns one organization-scoped page and its total.
func (s *Store) ZoneTemplatesPage(ctx context.Context, orgID int64, limit, offset int) ([]model.ZoneTemplate, int, error) {
	if orgID < 1 || limit < 1 || offset < 0 {
		return nil, 0, errors.New("store: invalid zone template page")
	}
	var total int
	if err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple,
		func(row *sql.Row) error { return row.Scan(&total) },
		`SELECT COUNT(*) FROM zone_templates WHERE org_id = ?`, orgID); err != nil {
		return nil, 0, err
	}
	rows, cancel, err := database.QueryContext(ctx, s.db, database.TimeoutComplex,
		`SELECT id, org_id, name, description, variables, body, created_at
		 FROM zone_templates WHERE org_id = ? ORDER BY name, id LIMIT ? OFFSET ?`, orgID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	items := make([]model.ZoneTemplate, 0, limit)
	for rows.Next() {
		item, scanErr := scanZoneTemplate(rows.Scan)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		items = append(items, item)
	}
	return items, total, rows.Err()
}

// ZoneTemplateByID reads one template without crossing organization boundaries.
func (s *Store) ZoneTemplateByID(ctx context.Context, orgID, templateID int64) (model.ZoneTemplate, error) {
	if orgID < 1 || templateID < 1 {
		return model.ZoneTemplate{}, ErrNotFound
	}
	var item model.ZoneTemplate
	err := database.QueryRowContext(ctx, s.db, database.TimeoutSimple, func(row *sql.Row) error {
		var scanErr error
		item, scanErr = scanZoneTemplate(row.Scan)
		return scanErr
	}, `SELECT id, org_id, name, description, variables, body, created_at
		FROM zone_templates WHERE org_id = ? AND id = ?`, orgID, templateID)
	return item, notFound(err)
}

// CreateZoneTemplate inserts one organization-owned zone blueprint.
func (s *Store) CreateZoneTemplate(ctx context.Context, item model.ZoneTemplate) (model.ZoneTemplate, error) {
	variables, err := json.Marshal(item.Variables)
	if err != nil {
		return model.ZoneTemplate{}, err
	}
	records, err := json.Marshal(item.Records)
	if err != nil {
		return model.ZoneTemplate{}, err
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`INSERT INTO zone_templates (org_id, name, description, variables, body, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`, item.OrgID, item.Name, item.Description,
		string(variables), string(records), database.FormatTime(now()))
	if isUniqueViolation(err) {
		return model.ZoneTemplate{}, ErrConflict
	}
	if err != nil {
		return model.ZoneTemplate{}, err
	}
	item.ID, err = result.LastInsertId()
	if err != nil {
		return model.ZoneTemplate{}, err
	}
	return s.ZoneTemplateByID(ctx, item.OrgID, item.ID)
}

// UpdateZoneTemplate replaces editable fields of one organization template.
func (s *Store) UpdateZoneTemplate(ctx context.Context, item model.ZoneTemplate) error {
	variables, err := json.Marshal(item.Variables)
	if err != nil {
		return err
	}
	records, err := json.Marshal(item.Records)
	if err != nil {
		return err
	}
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`UPDATE zone_templates SET name = ?, description = ?, variables = ?, body = ?
		 WHERE org_id = ? AND id = ?`, item.Name, item.Description, string(variables),
		string(records), item.OrgID, item.ID)
	if isUniqueViolation(err) {
		return ErrConflict
	}
	return affected(result, err)
}

// DeleteZoneTemplate removes one organization-owned template.
func (s *Store) DeleteZoneTemplate(ctx context.Context, orgID, templateID int64) error {
	result, err := database.ExecContext(ctx, s.db, database.TimeoutWrite,
		`DELETE FROM zone_templates WHERE org_id = ? AND id = ?`, orgID, templateID)
	return affected(result, err)
}
