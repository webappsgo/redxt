package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/user"
)

// ZoneTemplateInput contains a reusable zone blueprint's editable fields.
type ZoneTemplateInput struct {
	Name        string
	Description string
	Variables   []model.ZoneTemplateVariable
	Records     []model.ZoneTemplateRecord
}

// CreateZoneFromTemplate expands a template and atomically creates its zone
// and records after validating the caller's variable values.
func (s *Service) CreateZoneFromTemplate(ctx context.Context, orgID, actorID int64, templateID int64, in ZoneInput, values map[string]string) (model.Zone, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return model.Zone{}, err
	}
	template, err := s.store.ZoneTemplateByID(ctx, orgID, templateID)
	if err != nil {
		return model.Zone{}, mapStoreErr(err)
	}
	replacements := make([]string, 0, len(template.Variables)*8)
	known := make(map[string]struct{}, len(template.Variables))
	for _, variable := range template.Variables {
		name := strings.TrimSpace(variable.Name)
		if name == "" {
			return model.Zone{}, validationError("template variable names are required")
		}
		if _, exists := known[name]; exists {
			return model.Zone{}, validationError("template variable names must be unique")
		}
		known[name] = struct{}{}
		value, supplied := values[name]
		if !supplied {
			value = variable.Default
		}
		if strings.TrimSpace(value) == "" {
			return model.Zone{}, validationError(fmt.Sprintf("template variable %q is required", name))
		}
		upperName := strings.ToUpper(name)
		upperValue := strings.ToUpper(value)
		replacements = append(replacements,
			"${"+name+"}", value, "{"+name+"}", value,
			"${"+upperName+"}", upperValue, "{"+upperName+"}", upperValue,
		)
	}
	for name := range values {
		if _, exists := known[name]; !exists {
			return model.Zone{}, validationError(fmt.Sprintf("template variable %q is not declared", name))
		}
	}
	replacer := strings.NewReplacer(replacements...)
	records := make([]RecordInput, 0, len(template.Records))
	for _, record := range template.Records {
		records = append(records, RecordInput{
			Name: replacer.Replace(record.Name), Type: record.Type, TTL: record.TTL,
			RData: replacer.Replace(record.RData),
		})
	}
	return s.ImportZone(ctx, orgID, actorID, in, records)
}

// ZoneTemplates lists templates after checking organization membership.
func (s *Service) ZoneTemplates(ctx context.Context, orgID, actorID int64) ([]model.ZoneTemplate, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, err
	}
	items, err := s.store.ZoneTemplates(ctx, orgID)
	return items, mapStoreErr(err)
}

// ZoneTemplatesPage returns a bounded page after checking organization membership.
func (s *Service) ZoneTemplatesPage(ctx context.Context, orgID, actorID int64, limit, offset int) ([]model.ZoneTemplate, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	items, total, err := s.store.ZoneTemplatesPage(ctx, orgID, limit, offset)
	return items, total, mapStoreErr(err)
}

// ZoneTemplate reads a blueprint after checking organization membership.
func (s *Service) ZoneTemplate(ctx context.Context, orgID, actorID, templateID int64) (model.ZoneTemplate, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return model.ZoneTemplate{}, err
	}
	item, err := s.store.ZoneTemplateByID(ctx, orgID, templateID)
	return item, mapStoreErr(err)
}

// CreateZoneTemplate stores an org-owned blueprint for an authorized manager.
func (s *Service) CreateZoneTemplate(ctx context.Context, orgID, actorID int64, in ZoneTemplateInput) (model.ZoneTemplate, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return model.ZoneTemplate{}, err
	}
	item, err := normalizeZoneTemplate(orgID, in)
	if err != nil {
		return model.ZoneTemplate{}, err
	}
	created, err := s.store.CreateZoneTemplate(ctx, item)
	if err != nil {
		return model.ZoneTemplate{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "zone_template.created", model.ActorUser, actorID, created.ID, map[string]any{"name": created.Name})
	return created, nil
}

// UpdateZoneTemplate replaces one org-owned blueprint for an authorized manager.
func (s *Service) UpdateZoneTemplate(ctx context.Context, orgID, actorID, templateID int64, in ZoneTemplateInput) (model.ZoneTemplate, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return model.ZoneTemplate{}, err
	}
	item, err := normalizeZoneTemplate(orgID, in)
	if err != nil {
		return model.ZoneTemplate{}, err
	}
	item.ID = templateID
	if err := s.store.UpdateZoneTemplate(ctx, item); err != nil {
		return model.ZoneTemplate{}, mapStoreErr(err)
	}
	updated, err := s.store.ZoneTemplateByID(ctx, orgID, templateID)
	if err != nil {
		return model.ZoneTemplate{}, mapStoreErr(err)
	}
	s.audit(ctx, orgID, "zone_template.updated", model.ActorUser, actorID, templateID, map[string]any{"name": updated.Name})
	return updated, nil
}

// DeleteZoneTemplate removes one org-owned blueprint for an authorized manager.
func (s *Service) DeleteZoneTemplate(ctx context.Context, orgID, actorID, templateID int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return err
	}
	item, err := s.store.ZoneTemplateByID(ctx, orgID, templateID)
	if err != nil {
		return mapStoreErr(err)
	}
	if err := s.store.DeleteZoneTemplate(ctx, orgID, templateID); err != nil {
		return mapStoreErr(err)
	}
	s.audit(ctx, orgID, "zone_template.deleted", model.ActorUser, actorID, templateID, map[string]any{"name": item.Name})
	return nil
}

func normalizeZoneTemplate(orgID int64, in ZoneTemplateInput) (model.ZoneTemplate, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return model.ZoneTemplate{}, validationError("template name is required")
	}
	variables := append([]model.ZoneTemplateVariable(nil), in.Variables...)
	seen := make(map[string]struct{}, len(variables))
	for _, variable := range variables {
		variableName := strings.TrimSpace(variable.Name)
		if variableName == "" {
			return model.ZoneTemplate{}, validationError("template variable names are required")
		}
		if _, exists := seen[variableName]; exists {
			return model.ZoneTemplate{}, validationError("template variable names must be unique")
		}
		seen[variableName] = struct{}{}
	}
	records := append([]model.ZoneTemplateRecord(nil), in.Records...)
	for _, record := range records {
		if strings.TrimSpace(record.Name) == "" || strings.TrimSpace(record.Type) == "" || strings.TrimSpace(record.RData) == "" {
			return model.ZoneTemplate{}, validationError("template records require name, type, and rdata")
		}
	}
	return model.ZoneTemplate{
		OrgID: orgID, Name: name, Description: strings.TrimSpace(in.Description),
		Variables: variables, Records: records,
	}, nil
}
