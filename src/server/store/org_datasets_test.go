package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestOrgDatasetRecordsAreScopedToTheirOrganization(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	owner := makeUser(t, s, "dataset-owner", "dataset-owner@example.test")
	other := makeUser(t, s, "dataset-other", "dataset-other@example.test")
	org := makeOrg(t, s, "dataset-org", owner.ID)
	otherOrg := makeOrg(t, s, "other-dataset-org", other.ID)

	dataset, err := s.CreateOrgDataZone(ctx, OrgDataZone{OrgID: org.ID, Dataset: "inventory", Name: "Inventory", Zone: "data.example", SourceSettings: json.RawMessage(`{}`), Enabled: true})
	if err != nil {
		t.Fatalf("CreateOrgDataZone: %v", err)
	}
	entry, err := s.CreateOrgDatasetRecord(ctx, OrgDatasetRecord{OrgID: org.ID, DatasetID: dataset.ID, Key: "one", Value: `{"value":1}`, Metadata: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatalf("CreateOrgDatasetRecord: %v", err)
	}
	if _, err = s.OrgDataZoneByID(ctx, otherOrg.ID, dataset.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org dataset read error = %v, want not found", err)
	}
	if _, err = s.OrgDatasetRecordByID(ctx, otherOrg.ID, dataset.ID, entry.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org record read error = %v, want not found", err)
	}
	if err = s.DeleteOrgDataZone(ctx, org.ID, dataset.ID); err != nil {
		t.Fatalf("DeleteOrgDataZone: %v", err)
	}
	if _, err = s.OrgDatasetRecordByID(ctx, org.ID, dataset.ID, entry.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("record after dataset deletion error = %v, want not found", err)
	}
}

func TestSearchOrgDatasetRecordsExcludingFiltersBeforePagination(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	owner := makeUser(t, s, "dataset-filter-owner", "dataset-filter-owner@example.test")
	org := makeOrg(t, s, "dataset-filter-org", owner.ID)
	dataset, err := s.CreateOrgDataZone(ctx, OrgDataZone{OrgID: org.ID, Dataset: "inventory", Name: "Inventory", Zone: "data.example", SourceSettings: json.RawMessage(`{}`), Enabled: true})
	if err != nil {
		t.Fatalf("CreateOrgDataZone: %v", err)
	}
	var entries []OrgDatasetRecord
	for _, key := range []string{"alpha", "beta", "gamma"} {
		entry, createErr := s.CreateOrgDatasetRecord(ctx, OrgDatasetRecord{OrgID: org.ID, DatasetID: dataset.ID, Key: key, Value: key, Metadata: json.RawMessage(`{}`)})
		if createErr != nil {
			t.Fatalf("CreateOrgDatasetRecord(%s): %v", key, createErr)
		}
		entries = append(entries, entry)
	}
	items, total, err := s.SearchOrgDatasetRecordsExcluding(ctx, org.ID, dataset.ID, "", 1, 1, []int64{entries[0].ID})
	if err != nil {
		t.Fatalf("SearchOrgDatasetRecordsExcluding: %v", err)
	}
	if total != 2 || len(items) != 1 || items[0].Key != "gamma" {
		t.Fatalf("filtered page = %#v, total %d; want gamma from two visible records", items, total)
	}
}
