package service

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/user"
)

type OrgDataZoneInput struct {
	Dataset, Name, Description, Zone, SourceURL string
	SourceSettings                              map[string]any
	Enabled                                     *bool
}

type OrgDatasetPatch struct {
	Dataset, Name, Description, Zone, SourceURL *string
	SourceSettings                              *map[string]any
	Enabled                                     *bool
}

type OrgDatasetRecordInput struct {
	Key, Value string
	Metadata   map[string]any
}
type OrgDatasetRecordPatch struct {
	Key, Value *string
	Metadata   *map[string]any
}

var datasetIdentifier = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func (s *Service) OrgDataZones(ctx context.Context, orgID, actorID int64, limit, offset int) ([]store.OrgDataZone, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	if limit < 1 || limit > 250 || offset < 0 {
		return nil, 0, validationError("invalid dataset pagination")
	}
	items, total, err := s.store.OrgDataZones(ctx, orgID, limit, offset)
	return items, total, mapStoreErr(err)
}
func (s *Service) OrgDataZone(ctx context.Context, orgID, actorID, id int64) (store.OrgDataZone, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return store.OrgDataZone{}, err
	}
	item, err := s.store.OrgDataZoneByID(ctx, orgID, id)
	return item, mapStoreErr(err)
}
func (s *Service) CreateOrgDataZone(ctx context.Context, orgID, actorID int64, in OrgDataZoneInput) (store.OrgDataZone, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return store.OrgDataZone{}, err
	}
	item, err := normalizeOrgDataZone(orgID, in)
	if err != nil {
		return store.OrgDataZone{}, err
	}
	created, err := s.store.CreateOrgDataZone(ctx, item)
	return created, mapStoreErr(err)
}
func (s *Service) UpdateOrgDataZone(ctx context.Context, orgID, actorID, id int64, p OrgDatasetPatch) (store.OrgDataZone, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return store.OrgDataZone{}, err
	}
	item, err := s.store.OrgDataZoneByID(ctx, orgID, id)
	if err != nil {
		return store.OrgDataZone{}, mapStoreErr(err)
	}
	if p.Dataset != nil {
		item.Dataset = strings.TrimSpace(*p.Dataset)
	}
	if p.Name != nil {
		item.Name = strings.TrimSpace(*p.Name)
	}
	if p.Description != nil {
		item.Description = strings.TrimSpace(*p.Description)
	}
	if p.Zone != nil {
		item.Zone = strings.TrimSpace(*p.Zone)
	}
	if p.SourceURL != nil {
		item.SourceURL = strings.TrimSpace(*p.SourceURL)
	}
	if p.Enabled != nil {
		item.Enabled = *p.Enabled
	}
	if p.SourceSettings != nil {
		b, e := json.Marshal(*p.SourceSettings)
		if e != nil {
			return store.OrgDataZone{}, validationError("source_settings must be a JSON object")
		}
		item.SourceSettings = json.RawMessage(b)
	}
	if err = validateOrgDataZone(item); err != nil {
		return store.OrgDataZone{}, err
	}
	if err = s.store.UpdateOrgDataZone(ctx, item); err != nil {
		return store.OrgDataZone{}, mapStoreErr(err)
	}
	return s.store.OrgDataZoneByID(ctx, orgID, id)
}
func (s *Service) DeleteOrgDataZone(ctx context.Context, orgID, actorID, id int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return err
	}
	return mapStoreErr(s.store.DeleteOrgDataZone(ctx, orgID, id))
}

func normalizeOrgDataZone(orgID int64, in OrgDataZoneInput) (store.OrgDataZone, error) {
	settings := in.SourceSettings
	if settings == nil {
		settings = map[string]any{}
	}
	b, err := json.Marshal(settings)
	if err != nil {
		return store.OrgDataZone{}, validationError("source_settings must be a JSON object")
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	item := store.OrgDataZone{OrgID: orgID, Dataset: strings.TrimSpace(in.Dataset), Name: strings.TrimSpace(in.Name), Description: strings.TrimSpace(in.Description), Zone: strings.TrimSuffix(strings.TrimSpace(in.Zone), "."), SourceURL: strings.TrimSpace(in.SourceURL), SourceSettings: json.RawMessage(b), Enabled: enabled}
	if err = validateOrgDataZone(item); err != nil {
		return store.OrgDataZone{}, err
	}
	return item, nil
}
func validateOrgDataZone(item store.OrgDataZone) error {
	if !datasetIdentifier.MatchString(item.Dataset) {
		return validationError("dataset must be a lowercase URL-safe identifier")
	}
	if item.Name == "" || len(item.Name) > 120 {
		return validationError("dataset name is required and must be at most 120 characters")
	}
	if len(item.Description) > 2000 {
		return validationError("dataset description must be at most 2000 characters")
	}
	if item.Zone == "" || len(item.Zone) > 253 || strings.ContainsAny(item.Zone, " /\\") {
		return validationError("dataset zone must be a valid DNS name")
	}
	if len(item.SourceURL) > 2048 {
		return validationError("source_url must be at most 2048 characters")
	}
	var obj map[string]any
	if json.Unmarshal([]byte(item.SourceSettings), &obj) != nil || obj == nil {
		return validationError("source_settings must be a JSON object")
	}
	return nil
}

func (s *Service) OrgDatasetRecords(ctx context.Context, orgID, actorID, datasetID int64, limit, offset int) ([]store.OrgDatasetRecord, int, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return nil, 0, err
	}
	if _, err := s.store.OrgDataZoneByID(ctx, orgID, datasetID); err != nil {
		return nil, 0, mapStoreErr(err)
	}
	if limit < 1 || limit > 250 || offset < 0 {
		return nil, 0, validationError("invalid dataset record pagination")
	}
	items, total, err := s.store.OrgDatasetRecords(ctx, orgID, datasetID, limit, offset)
	return items, total, mapStoreErr(err)
}
func (s *Service) OrgDatasetRecord(ctx context.Context, orgID, actorID, datasetID, id int64) (store.OrgDatasetRecord, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRead); err != nil {
		return store.OrgDatasetRecord{}, err
	}
	if _, err := s.store.OrgDataZoneByID(ctx, orgID, datasetID); err != nil {
		return store.OrgDatasetRecord{}, mapStoreErr(err)
	}
	item, err := s.store.OrgDatasetRecordByID(ctx, orgID, datasetID, id)
	return item, mapStoreErr(err)
}
func (s *Service) CreateOrgDatasetRecord(ctx context.Context, orgID, actorID, datasetID int64, in OrgDatasetRecordInput) (store.OrgDatasetRecord, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRecordsWrite); err != nil {
		return store.OrgDatasetRecord{}, err
	}
	if _, err := s.store.OrgDataZoneByID(ctx, orgID, datasetID); err != nil {
		return store.OrgDatasetRecord{}, mapStoreErr(err)
	}
	item, err := normalizeOrgDatasetRecord(orgID, datasetID, in)
	if err != nil {
		return store.OrgDatasetRecord{}, err
	}
	created, err := s.store.CreateOrgDatasetRecord(ctx, item)
	return created, mapStoreErr(err)
}
func (s *Service) UpdateOrgDatasetRecord(ctx context.Context, orgID, actorID, datasetID, id int64, p OrgDatasetRecordPatch) (store.OrgDatasetRecord, error) {
	if _, err := s.require(ctx, orgID, actorID, user.PermRecordsWrite); err != nil {
		return store.OrgDatasetRecord{}, err
	}
	item, err := s.store.OrgDatasetRecordByID(ctx, orgID, datasetID, id)
	if err != nil {
		return store.OrgDatasetRecord{}, mapStoreErr(err)
	}
	if p.Key != nil {
		item.Key = strings.TrimSpace(*p.Key)
	}
	if p.Value != nil {
		item.Value = *p.Value
	}
	if p.Metadata != nil {
		b, e := json.Marshal(*p.Metadata)
		if e != nil {
			return store.OrgDatasetRecord{}, validationError("metadata must be a JSON object")
		}
		item.Metadata = json.RawMessage(b)
	}
	if err = validateOrgDatasetRecord(item); err != nil {
		return store.OrgDatasetRecord{}, err
	}
	if err = s.store.UpdateOrgDatasetRecord(ctx, item); err != nil {
		return store.OrgDatasetRecord{}, mapStoreErr(err)
	}
	return s.store.OrgDatasetRecordByID(ctx, orgID, datasetID, id)
}
func (s *Service) DeleteOrgDatasetRecord(ctx context.Context, orgID, actorID, datasetID, id int64) error {
	if _, err := s.require(ctx, orgID, actorID, user.PermZonesManage); err != nil {
		return err
	}
	return mapStoreErr(s.store.DeleteOrgDatasetRecord(ctx, orgID, datasetID, id))
}
func normalizeOrgDatasetRecord(orgID, datasetID int64, in OrgDatasetRecordInput) (store.OrgDatasetRecord, error) {
	metadata := in.Metadata
	if metadata == nil {
		metadata = map[string]any{}
	}
	b, err := json.Marshal(metadata)
	if err != nil {
		return store.OrgDatasetRecord{}, validationError("metadata must be a JSON object")
	}
	item := store.OrgDatasetRecord{OrgID: orgID, DatasetID: datasetID, Key: strings.TrimSpace(in.Key), Value: in.Value, Metadata: json.RawMessage(b)}
	if err = validateOrgDatasetRecord(item); err != nil {
		return store.OrgDatasetRecord{}, err
	}
	return item, nil
}
func validateOrgDatasetRecord(item store.OrgDatasetRecord) error {
	if item.Key == "" || len(item.Key) > 512 || strings.ContainsAny(item.Key, "\r\n\x00") {
		return validationError("record key is required and must be at most 512 characters")
	}
	if len(item.Value) > 1<<20 {
		return validationError("record value exceeds 1 MiB")
	}
	var obj map[string]any
	if json.Unmarshal([]byte(item.Metadata), &obj) != nil || obj == nil {
		return validationError("metadata must be a JSON object")
	}
	return nil
}
