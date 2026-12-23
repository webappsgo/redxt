package handler

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/cve"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestPublicCVEDataRoutesSearchAndReadPublishedRecords(t *testing.T) {
	updater := newPublicCVEUpdater(t)
	ts := newTestServer(t)
	ts.handler.cve = updater

	search := ts.do(t, http.MethodGet, ts.base+"/data/cve/search?query=remote+code&limit=1&page=1", nil)
	if search.Code != http.StatusOK {
		t.Fatalf("search status = %d: %s", search.Code, search.Body.String())
	}
	var searchResponse struct {
		OK         bool              `json:"ok"`
		Data       []json.RawMessage `json:"data"`
		Pagination struct {
			Page  int `json:"page"`
			Total int `json:"total"`
			Limit int `json:"limit"`
			Pages int `json:"pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(search.Body.Bytes(), &searchResponse); err != nil {
		t.Fatal(err)
	}
	if !searchResponse.OK || len(searchResponse.Data) != 1 || searchResponse.Pagination.Page != 1 || searchResponse.Pagination.Total != 2 || searchResponse.Pagination.Limit != 1 || searchResponse.Pagination.Pages != 2 {
		t.Fatalf("search response = %+v", searchResponse)
	}

	read := ts.do(t, http.MethodGet, ts.base+"/data/cve/cve-2025-0001", nil)
	if read.Code != http.StatusOK {
		t.Fatalf("read status = %d: %s", read.Code, read.Body.String())
	}
	var readResponse struct {
		OK   bool            `json:"ok"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(read.Body.Bytes(), &readResponse); err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if !readResponse.OK || json.Unmarshal(readResponse.Data, &record) != nil || record["id"] != "CVE-2025-0001" {
		t.Fatalf("read response = %s", read.Body.String())
	}
}

func TestPublicDatasetRoutesBoundSearchAndHideUnavailableData(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.cve = newPublicCVEUpdater(t)

	badLimit := ts.do(t, http.MethodGet, ts.base+"/data/cve/search?limit=251", nil)
	if badLimit.Code != http.StatusBadRequest {
		t.Fatalf("oversized search limit status = %d", badLimit.Code)
	}
	unknown := ts.do(t, http.MethodGet, ts.base+"/data/not-published/search", nil)
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown dataset status = %d", unknown.Code)
	}
	ts.handler.cve = nil
	unavailable := ts.do(t, http.MethodGet, ts.base+"/data/cve/search", nil)
	if unavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable dataset status = %d", unavailable.Code)
	}
}

func TestPublicGenericDatasetSearchAndReadPublishedOrgData(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	s := ts.svc.Store()
	owner, err := s.CreateUser(ctx, model.User{Username: "public-dataset-owner", Email: "public-dataset-owner@example.test", PasswordHash: "hash", Role: "user", Status: "active"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	org, err := s.CreateOrg(ctx, model.Org{Slug: "public-dataset-org", Name: "Public Dataset", OwnerID: owner.ID, Visibility: model.VisibilityPrivate})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	dataset, err := s.CreateOrgDataZone(ctx, store.OrgDataZone{
		OrgID: org.ID, Dataset: "inventory", Name: "Inventory", Zone: "inventory.example.test",
		SourceURL: "https://private.example.test/source", SourceSettings: json.RawMessage(`{"token":"private"}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateOrgDataZone: %v", err)
	}
	for _, record := range []store.OrgDatasetRecord{
		{OrgID: org.ID, DatasetID: dataset.ID, Key: "alpha", Value: `{"name":"alpha"}`, Metadata: json.RawMessage(`{"internal":"private"}`)},
		{OrgID: org.ID, DatasetID: dataset.ID, Key: "beta", Value: `{"name":"beta"}`, Metadata: json.RawMessage(`{}`)},
	} {
		if _, err := s.CreateOrgDatasetRecord(ctx, record); err != nil {
			t.Fatalf("CreateOrgDatasetRecord(%s): %v", record.Key, err)
		}
	}

	search := ts.do(t, http.MethodGet, ts.base+"/data/inventory/search?query=alpha&limit=1&page=1", nil)
	if search.Code != http.StatusOK || !strings.Contains(search.Body.String(), `"total": 1`) || !strings.Contains(search.Body.String(), `"key": "alpha"`) {
		t.Fatalf("generic dataset search status=%d body=%s", search.Code, search.Body.String())
	}
	for _, private := range []string{"public-dataset-org", "private.example.test", "source_settings", "internal"} {
		if strings.Contains(search.Body.String(), private) {
			t.Fatalf("generic dataset search leaked %q: %s", private, search.Body.String())
		}
	}
	entry := ts.do(t, http.MethodGet, ts.base+"/data/inventory/alpha", nil)
	if entry.Code != http.StatusOK || !strings.Contains(entry.Body.String(), `"key": "alpha"`) {
		t.Fatalf("generic dataset entry status=%d body=%s", entry.Code, entry.Body.String())
	}
	for _, private := range []string{"public-dataset-org", "private.example.test", "source_settings", "internal"} {
		if strings.Contains(entry.Body.String(), private) {
			t.Fatalf("generic dataset entry leaked %q: %s", private, entry.Body.String())
		}
	}

	if _, err := s.CreateOrgDataZone(ctx, store.OrgDataZone{
		OrgID: org.ID, Dataset: "hidden", Name: "Hidden", Zone: "hidden.example.test",
		SourceSettings: json.RawMessage(`{}`), Enabled: false,
	}); err != nil {
		t.Fatalf("Create disabled OrgDataZone: %v", err)
	}
	disabled := ts.do(t, http.MethodGet, ts.base+"/data/hidden/search", nil)
	if disabled.Code != http.StatusNotFound {
		t.Fatalf("disabled generic dataset status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	otherOwner, err := s.CreateUser(ctx, model.User{Username: "duplicate-dataset-owner", Email: "duplicate-dataset-owner@example.test", PasswordHash: "hash", Role: "user", Status: "active"})
	if err != nil {
		t.Fatalf("Create duplicate dataset owner: %v", err)
	}
	otherOrg, err := s.CreateOrg(ctx, model.Org{Slug: "duplicate-dataset-org", Name: "Duplicate Dataset", OwnerID: otherOwner.ID, Visibility: model.VisibilityPrivate})
	if err != nil {
		t.Fatalf("Create duplicate dataset org: %v", err)
	}
	if _, err := s.CreateOrgDataZone(ctx, store.OrgDataZone{
		OrgID: otherOrg.ID, Dataset: "inventory", Name: "Inventory", Zone: "other-inventory.example.test",
		SourceSettings: json.RawMessage(`{}`), Enabled: true,
	}); err != nil {
		t.Fatalf("Create colliding OrgDataZone: %v", err)
	}
	ambiguous := ts.do(t, http.MethodGet, ts.base+"/data/inventory/search", nil)
	if ambiguous.Code != http.StatusNotFound {
		t.Fatalf("ambiguous generic dataset status=%d body=%s", ambiguous.Code, ambiguous.Body.String())
	}
}

func TestGatewayCustomDomainPublishesOnlyItsOrganizationsEnabledData(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	s := ts.svc.Store()
	owner, err := s.CreateUser(ctx, model.User{Username: "gateway-owner", Email: "gateway-owner@example.test", PasswordHash: "hash", Role: "user", Status: "active"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	org, err := s.CreateOrg(ctx, model.Org{Slug: "gateway-org", Name: "Gateway", OwnerID: owner.ID, Visibility: model.VisibilityPrivate})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	zone, err := s.CreateOrgDataZone(ctx, store.OrgDataZone{OrgID: org.ID, Dataset: "inventory", Name: "Inventory", Zone: "data.example.test", SourceURL: "https://private.example.test/source", SourceSettings: json.RawMessage(`{"token":"private"}`), Enabled: true})
	if err != nil {
		t.Fatalf("CreateOrgDataZone: %v", err)
	}
	if _, err = s.CreateOrgDatasetRecord(ctx, store.OrgDatasetRecord{OrgID: org.ID, DatasetID: zone.ID, Key: "alpha", Value: `{"name":"alpha"}`, Metadata: json.RawMessage(`{"internal":"private"}`)}); err != nil {
		t.Fatalf("CreateOrgDatasetRecord: %v", err)
	}
	if _, err = s.CreateOrgDataZone(ctx, store.OrgDataZone{OrgID: org.ID, Dataset: "disabled", Name: "Disabled", Zone: "disabled.example.test", SourceSettings: json.RawMessage(`{}`), Enabled: false}); err != nil {
		t.Fatalf("Create disabled OrgDataZone: %v", err)
	}
	otherOwner, err := s.CreateUser(ctx, model.User{Username: "other-gateway-owner", Email: "other-gateway-owner@example.test", PasswordHash: "hash", Role: "user", Status: "active"})
	if err != nil {
		t.Fatalf("Create other user: %v", err)
	}
	otherOrg, err := s.CreateOrg(ctx, model.Org{Slug: "other-gateway-org", Name: "Other Gateway", OwnerID: otherOwner.ID, Visibility: model.VisibilityPrivate})
	if err != nil {
		t.Fatalf("Create other org: %v", err)
	}
	otherZone, err := s.CreateOrgDataZone(ctx, store.OrgDataZone{OrgID: otherOrg.ID, Dataset: "inventory", Name: "Other Inventory", Zone: "other.example.test", SourceSettings: json.RawMessage(`{}`), Enabled: true})
	if err != nil {
		t.Fatalf("Create other OrgDataZone: %v", err)
	}
	if _, err = s.CreateOrgDatasetRecord(ctx, store.OrgDatasetRecord{OrgID: otherOrg.ID, DatasetID: otherZone.ID, Key: "other-only", Value: "secret", Metadata: json.RawMessage(`{}`)}); err != nil {
		t.Fatalf("Create other OrgDatasetRecord: %v", err)
	}
	gateway := middleware.CustomDomain(middleware.CustomDomainOptions{
		Gateway: ts.handler.CustomDomainGateway(),
		Resolve: func(context.Context, string) (model.Domain, bool, error) {
			return model.Domain{ID: 1, OrgID: org.ID, Name: "data.example.test", Purpose: model.PurposeGateway, Status: model.DomainActive, VerificationStatus: model.VerificationVerified}, true, nil
		},
	})
	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://data.example.test"+path, nil)
		req.Host = "data.example.test"
		rec := httptest.NewRecorder()
		gateway(ts.mux).ServeHTTP(rec, req)
		return rec
	}
	entry := request(ts.base + "/data/inventory/alpha")
	if entry.Code != http.StatusOK {
		t.Fatalf("gateway entry status=%d body=%s", entry.Code, entry.Body.String())
	}
	if strings.Contains(entry.Body.String(), "org_id") || strings.Contains(entry.Body.String(), "source.example.test") || strings.Contains(entry.Body.String(), "internal") {
		t.Fatalf("gateway leaked internal metadata: %s", entry.Body.String())
	}
	for _, path := range []string{"/inventory/alpha", "/data/inventory/alpha"} {
		response := request(path)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"key": "alpha"`) {
			t.Errorf("gateway vanity path %q status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
	search := request(ts.base + "/data/inventory/search?query=alpha&limit=1&page=1")
	if search.Code != http.StatusOK || !strings.Contains(search.Body.String(), `"total": 1`) {
		t.Fatalf("gateway search status=%d body=%s", search.Code, search.Body.String())
	}
	for _, path := range []string{ts.base + "/data/disabled/alpha", ts.base + "/data/unknown/alpha", ts.base + "/data/inventory/missing", ts.base + "/data/inventory/other-only", "/"} {
		response := request(path)
		if response.Code != http.StatusNotFound {
			t.Errorf("gateway path %q status=%d, want 404; body=%s", path, response.Code, response.Body.String())
		}
	}
	post := httptest.NewRequest(http.MethodPost, "https://data.example.test"+ts.base+"/data/inventory/search", nil)
	post.Host = "data.example.test"
	postResponse := httptest.NewRecorder()
	gateway(ts.mux).ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusNotFound {
		t.Fatalf("gateway write request status=%d, want 404", postResponse.Code)
	}
}

func TestPublicCVEAndDataVirtualHosts(t *testing.T) {
	cfg := config.DefaultConfig()
	urls := urlvars.New(urlvars.Options{Domain: "example.com", Hostname: "example.com"})
	ts := newTestServer(t)
	ctx := context.Background()
	owner, err := ts.svc.Store().CreateUser(ctx, model.User{Username: "public-host-owner", Email: "public-host-owner@example.test", PasswordHash: "hash", Role: "user", Status: "active"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	org, err := ts.svc.Store().CreateOrg(ctx, model.Org{Slug: "public-host-org", Name: "Public Host", OwnerID: owner.ID, Visibility: model.VisibilityPrivate})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	dataset, err := ts.svc.Store().CreateOrgDataZone(ctx, store.OrgDataZone{OrgID: org.ID, Dataset: "inventory", Name: "Inventory", Zone: "inventory.example.test", SourceSettings: json.RawMessage(`{}`), Enabled: true})
	if err != nil {
		t.Fatalf("CreateOrgDataZone: %v", err)
	}
	if _, err := ts.svc.Store().CreateOrgDatasetRecord(ctx, store.OrgDatasetRecord{OrgID: org.ID, DatasetID: dataset.ID, Key: "alpha", Value: "visible", Metadata: json.RawMessage(`{"internal":"private"}`)}); err != nil {
		t.Fatalf("CreateOrgDatasetRecord: %v", err)
	}
	hostRoutes := PublicDataHosts(cfg, urls, newPublicCVEUpdater(t), ts.svc.Store())

	search := httptest.NewRequest(http.MethodGet, "https://cve.example.com/search?query=remote", nil)
	search.Host = "cve.example.com"
	searchResponse := httptest.NewRecorder()
	handled := hostRoutes(searchResponse, search)
	if !handled || searchResponse.Code != http.StatusOK {
		t.Fatalf("cve-host search handled=%t status=%d", handled, searchResponse.Code)
	}

	redirect := httptest.NewRequest(http.MethodGet, "https://cve.example.com/CVE-2025-0001", nil)
	redirect.Host = "cve.example.com"
	redirectResponse := httptest.NewRecorder()
	if !hostRoutes(redirectResponse, redirect) || redirectResponse.Code != http.StatusFound || redirectResponse.Header().Get("Location") != "https://nvd.nist.gov/vuln/detail/CVE-2025-0001" {
		t.Fatalf("cve redirect status=%d location=%q", redirectResponse.Code, redirectResponse.Header().Get("Location"))
	}

	data := httptest.NewRequest(http.MethodGet, "https://data.example.com/cve/CVE-2025-0001", nil)
	data.Host = "data.example.com"
	dataResponse := httptest.NewRecorder()
	handled = hostRoutes(dataResponse, data)
	if !handled || dataResponse.Code != http.StatusOK {
		t.Fatalf("data-host read handled=%t status=%d", handled, dataResponse.Code)
	}
	for _, path := range []string{"/inventory/alpha", "/data/inventory/alpha"} {
		request := httptest.NewRequest(http.MethodGet, "https://data.example.com"+path, nil)
		request.Host = "data.example.com"
		response := httptest.NewRecorder()
		if !hostRoutes(response, request) || response.Code != http.StatusOK {
			t.Fatalf("generic data-host read path=%q status=%d body=%s", path, response.Code, response.Body.String())
		}
		if !strings.Contains(response.Body.String(), `"key": "alpha"`) || !strings.Contains(response.Body.String(), `"value": "visible"`) || strings.Contains(response.Body.String(), "internal") {
			t.Fatalf("generic data-host response leaked metadata or omitted entry: %s", response.Body.String())
		}
	}

	unrelated := httptest.NewRequest(http.MethodGet, "https://example.com/search", nil)
	unrelated.Host = "example.com"
	if hostRoutes(httptest.NewRecorder(), unrelated) {
		t.Fatal("apex request was handled as a CVE virtual-host route")
	}
}

func TestWhoAmIVirtualHostReportsOnlyAvailableHTTPDiagnostics(t *testing.T) {
	cfg := config.DefaultConfig()
	urls := urlvars.New(urlvars.Options{Domain: "example.com", Hostname: "example.com"})
	hostRoutes := PublicDataHosts(cfg, urls, nil)

	req := httptest.NewRequest(http.MethodGet, "https://whoami.example.com/", nil)
	req.Host = "whoami.example.com"
	req.RemoteAddr = "198.51.100.24:4321"
	req.TLS = &tls.ConnectionState{}
	recorder := httptest.NewRecorder()
	handled := hostRoutes(recorder, req)
	if !handled || recorder.Code != http.StatusOK {
		t.Fatalf("whoami request handled=%t status=%d", handled, recorder.Code)
	}
	if recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("whoami Cache-Control = %q", recorder.Header().Get("Cache-Control"))
	}
	var response struct {
		ClientIP     string  `json:"client_ip"`
		Transport    string  `json:"transport"`
		ECS          *string `json:"ecs"`
		ResolverPath *string `json:"resolver_path"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.ClientIP != "198.51.100.24" || response.Transport != "https" || response.ECS != nil || response.ResolverPath != nil {
		t.Fatalf("whoami response = %+v", response)
	}

	proxied := httptest.NewRequest(http.MethodGet, "http://whoami.example.com/", nil)
	proxied.Host = "whoami.example.com"
	proxied.RemoteAddr = "127.0.0.1:8080"
	proxied.Header.Set(urlvars.HeaderCFConnectingIP, "203.0.113.9")
	proxied.Header.Set(urlvars.HeaderForwardedProto, "https")
	proxiedRecorder := httptest.NewRecorder()
	if !hostRoutes(proxiedRecorder, proxied) || proxiedRecorder.Code != http.StatusOK {
		t.Fatalf("proxied whoami status = %d", proxiedRecorder.Code)
	}
	if err := json.Unmarshal(proxiedRecorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.ClientIP != "203.0.113.9" || response.Transport != "https" {
		t.Fatalf("proxied whoami response = %+v", response)
	}
}

func newPublicCVEUpdater(t *testing.T) *cve.Updater {
	t.Helper()
	dir := t.TempDir()
	data := []byte(`[{"id":"CVE-2025-0001","description":"remote code execution"},{"id":"CVE-2025-0002","description":"remote code disclosure"},{"id":"CVE-2025-0003","description":"local privilege escalation"}]`)
	if err := os.WriteFile(filepath.Join(dir, "nvd.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nvd.last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
		t.Fatal(err)
	}
	updater := &cve.Updater{Dir: dir}
	if err := updater.Load(); err != nil {
		t.Fatal(err)
	}
	return updater
}
