package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/webappsgo/redxt/src/server/store"
)

func TestOrgDatasetListsUseStandardPagination(t *testing.T) {
	ts := newTestServer(t)
	ownerCookie := ts.account(t, "datasetpageowner")
	owner, _, err := ts.svc.ResolveSession(context.Background(), ownerCookie.Value)
	if err != nil {
		t.Fatalf("ResolveSession: %v", err)
	}
	access, err := ts.svc.AccessBySlug(context.Background(), "datasetpageowner", owner.ID)
	if err != nil {
		t.Fatalf("AccessBySlug: %v", err)
	}
	dataset, err := ts.svc.Store().CreateOrgDataZone(context.Background(), store.OrgDataZone{
		OrgID: access.Org.ID, Dataset: "inventory", Name: "Inventory", Zone: "inventory.example.test",
		SourceSettings: json.RawMessage(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateOrgDataZone: %v", err)
	}
	for _, key := range []string{"alpha", "beta"} {
		if _, err := ts.svc.Store().CreateOrgDatasetRecord(context.Background(), store.OrgDatasetRecord{
			OrgID: access.Org.ID, DatasetID: dataset.ID, Key: key, Value: `{}`, Metadata: json.RawMessage(`{}`),
		}); err != nil {
			t.Fatalf("CreateOrgDatasetRecord(%s): %v", key, err)
		}
	}
	base := ts.base + "/orgs/datasetpageowner/data-zones"
	assertPage := func(path string, wantPage int, wantTotal int) {
		t.Helper()
		response := ts.do(t, http.MethodGet, path, nil, ownerCookie)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d: %s", path, response.Code, response.Body.String())
		}
		var body struct {
			OK         bool              `json:"ok"`
			Data       []json.RawMessage `json:"data"`
			Pagination struct {
				Page  int `json:"page"`
				Limit int `json:"limit"`
				Total int `json:"total"`
				Pages int `json:"pages"`
			} `json:"pagination"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if !body.OK || len(body.Data) != 1 || body.Pagination.Page != wantPage || body.Pagination.Limit != 1 || body.Pagination.Total != wantTotal || body.Pagination.Pages != wantTotal {
			t.Fatalf("GET %s response = %+v", path, body)
		}
	}
	assertPage(base+"?page=1&limit=1", 1, 1)
	records := base + "/" + strconv.FormatInt(dataset.ID, 10) + "/records"
	assertPage(records+"?page=1&limit=1", 1, 2)
	assertPage(records+"?page=2&limit=1", 2, 2)
	invalid := ts.do(t, http.MethodGet, records+"?limit=251", nil, ownerCookie)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("oversized dataset page status = %d, want 400", invalid.Code)
	}
}
