package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/server/store"
)

func TestGeoIPContentRestrictionsCoverCVEEntryAndSearch(t *testing.T) {
	ts := newTestServer(t)
	ts.handler.cve = newPublicCVEUpdater(t)
	ts.handler.config.Server.GeoIP.ContentRestrictions = map[string][]string{
		"US": {"cve:CVE-2025-0001"},
	}
	geo := middleware.GeoIP(middleware.GeoIPOptions{
		Lookup: func(string) (middleware.GeoResult, bool) {
			return middleware.GeoResult{Country: "US", CountryLookupAvailable: true}, true
		},
	})
	handler := geo(ts.mux)
	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	entry := request(ts.base + "/data/cve/CVE-2025-0001")
	if entry.Code != http.StatusForbidden {
		t.Fatalf("restricted CVE entry status = %d, want 403: %s", entry.Code, entry.Body.String())
	}
	search := request(ts.base + "/data/cve/search?query=remote+code&limit=10&offset=0")
	if search.Code != http.StatusOK || strings.Contains(search.Body.String(), "CVE-2025-0001") || !strings.Contains(search.Body.String(), "CVE-2025-0002") || !strings.Contains(search.Body.String(), `"total": 1`) {
		t.Fatalf("restricted CVE search status = %d, body = %s", search.Code, search.Body.String())
	}
}

func TestGeoIPContentRestrictionLookupFailureFailsOpenAndUnknownCanBeRestricted(t *testing.T) {
	ts := newTestServer(t)
	h := &Handler{config: ts.handler.config}
	h.config.Server.GeoIP.ContentRestrictions = map[string][]string{
		"UNKNOWN": {"dataset:42"},
	}
	lookupRequest := func(country string, available bool) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "https://data.example.test/data/inventory/item", nil)
		var wrapped http.Handler = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if h.publicContentRestricted(r, "dataset", "42") {
				req = r
			}
		})
		wrapped = middleware.GeoIP(middleware.GeoIPOptions{
			Lookup: func(string) (middleware.GeoResult, bool) {
				return middleware.GeoResult{Country: country, CountryLookupAvailable: available}, true
			},
		})(wrapped)
		wrapped.ServeHTTP(httptest.NewRecorder(), req)
		return req
	}
	unknown := lookupRequest("", true)
	geo, found := middleware.GeoFromContext(unknown.Context())
	if !found || !geo.CountryLookupAvailable {
		t.Fatal("UNKNOWN request lost its successful country lookup annotation")
	}
	if !h.publicContentRestricted(unknown, "dataset", "42") {
		t.Fatal("successful UNKNOWN lookup did not apply the explicit content restriction")
	}
	unavailable := lookupRequest("", false)
	if h.publicContentRestricted(unavailable, "dataset", "42") {
		t.Fatal("unavailable country lookup did not fail open")
	}
	h.config.Server.Tor.OnionAddress = "redxt-example.onion"
	h.config.Server.GeoIP.ContentRestrictions = map[string][]string{"TOR": {"dataset:42"}}
	tor := httptest.NewRequest(http.MethodGet, "http://redxt-example.onion/data/inventory/item", nil)
	if !h.publicContentRestricted(tor, "dataset", "42") {
		t.Fatal("configured Tor request did not match the TOR content restriction")
	}
	h.config.Server.Tor.OnionAddress = ""
	h.config.Server.GeoIP.ContentRestrictions = map[string][]string{"US": {"dataset:42"}}
	allowlisted := false
	allowlist := middleware.Allowlist(middleware.AllowlistOptions{Enabled: true, Contains: func(string) bool { return true }})
	geoMiddleware := middleware.GeoIP(middleware.GeoIPOptions{Lookup: func(string) (middleware.GeoResult, bool) {
		return middleware.GeoResult{Country: "US", CountryLookupAvailable: true}, true
	}})
	allowlist(geoMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		allowlisted = h.publicContentRestricted(r, "dataset", "42")
	}))).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://data.example.test/data/inventory/item", nil))
	if allowlisted {
		t.Fatal("allowlisted request was denied by a content restriction")
	}
}

func TestGeoIPContentRestrictionsFilterGatewaySearchByImmutableRecordID(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	dataStore := ts.svc.Store()
	owner, err := dataStore.CreateUser(ctx, model.User{Username: "geo-owner", Email: "geo-owner@example.test", PasswordHash: "hash", Role: "user", Status: "active"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	org, err := dataStore.CreateOrg(ctx, model.Org{Slug: "geo-org", Name: "Geo Org", OwnerID: owner.ID, Visibility: model.VisibilityPrivate})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	dataset, err := dataStore.CreateOrgDataZone(ctx, store.OrgDataZone{OrgID: org.ID, Dataset: "inventory", Name: "Inventory", Zone: "data.example.test", SourceSettings: json.RawMessage(`{}`), Enabled: true})
	if err != nil {
		t.Fatalf("CreateOrgDataZone: %v", err)
	}
	blocked, err := dataStore.CreateOrgDatasetRecord(ctx, store.OrgDatasetRecord{OrgID: org.ID, DatasetID: dataset.ID, Key: "alpha", Value: "restricted", Metadata: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatalf("Create restricted record: %v", err)
	}
	if _, err = dataStore.CreateOrgDatasetRecord(ctx, store.OrgDatasetRecord{OrgID: org.ID, DatasetID: dataset.ID, Key: "beta", Value: "visible", Metadata: json.RawMessage(`{}`)}); err != nil {
		t.Fatalf("Create visible record: %v", err)
	}
	ts.handler.config.Server.GeoIP.ContentRestrictions = map[string][]string{"US": {"dataset:" + strconv.FormatInt(blocked.ID, 10)}}
	gateway := middleware.CustomDomain(middleware.CustomDomainOptions{
		Gateway: ts.handler.CustomDomainGateway(),
		Resolve: func(context.Context, string) (model.Domain, bool, error) {
			return model.Domain{ID: 1, OrgID: org.ID, Name: "data.example.test", Purpose: model.PurposeGateway, Status: model.DomainActive, VerificationStatus: model.VerificationVerified}, true, nil
		},
	})
	geo := middleware.GeoIP(middleware.GeoIPOptions{
		Lookup: func(string) (middleware.GeoResult, bool) {
			return middleware.GeoResult{Country: "US", CountryLookupAvailable: true}, true
		},
	})
	handler := geo(gateway(ts.mux))
	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://data.example.test"+path, nil)
		req.Host = "data.example.test"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	entry := request(ts.base + "/data/inventory/alpha")
	if entry.Code != http.StatusForbidden {
		t.Fatalf("restricted dataset entry status = %d, want 403: %s", entry.Code, entry.Body.String())
	}
	search := request(ts.base + "/data/inventory/search?limit=1&offset=0")
	if search.Code != http.StatusOK || strings.Contains(search.Body.String(), "restricted") || !strings.Contains(search.Body.String(), `"key": "beta"`) || !strings.Contains(search.Body.String(), `"total": 1`) {
		t.Fatalf("filtered gateway search status = %d, body = %s", search.Code, search.Body.String())
	}
}

func TestGeoIPContentRestrictionsFilterGenericPublicDatasetByImmutableRecordID(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	dataStore := ts.svc.Store()
	owner, err := dataStore.CreateUser(ctx, model.User{Username: "generic-geo-owner", Email: "generic-geo-owner@example.test", PasswordHash: "hash", Role: "user", Status: "active"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	org, err := dataStore.CreateOrg(ctx, model.Org{Slug: "generic-geo-org", Name: "Generic Geo", OwnerID: owner.ID, Visibility: model.VisibilityPrivate})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	dataset, err := dataStore.CreateOrgDataZone(ctx, store.OrgDataZone{OrgID: org.ID, Dataset: "inventory", Name: "Inventory", Zone: "inventory.example.test", SourceSettings: json.RawMessage(`{}`), Enabled: true})
	if err != nil {
		t.Fatalf("CreateOrgDataZone: %v", err)
	}
	blocked, err := dataStore.CreateOrgDatasetRecord(ctx, store.OrgDatasetRecord{OrgID: org.ID, DatasetID: dataset.ID, Key: "alpha", Value: "restricted", Metadata: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatalf("Create restricted record: %v", err)
	}
	if _, err = dataStore.CreateOrgDatasetRecord(ctx, store.OrgDatasetRecord{OrgID: org.ID, DatasetID: dataset.ID, Key: "beta", Value: "visible", Metadata: json.RawMessage(`{}`)}); err != nil {
		t.Fatalf("Create visible record: %v", err)
	}
	ts.handler.config.Server.GeoIP.ContentRestrictions = map[string][]string{"US": {"dataset:" + strconv.FormatInt(blocked.ID, 10)}}
	geo := middleware.GeoIP(middleware.GeoIPOptions{
		Lookup: func(string) (middleware.GeoResult, bool) {
			return middleware.GeoResult{Country: "US", CountryLookupAvailable: true}, true
		},
	})
	handler := geo(ts.mux)
	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, ts.base+path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	entry := request("/data/inventory/alpha")
	if entry.Code != http.StatusForbidden {
		t.Fatalf("restricted generic dataset entry status = %d, want 403: %s", entry.Code, entry.Body.String())
	}
	search := request("/data/inventory/search?limit=1&offset=0")
	if search.Code != http.StatusOK || strings.Contains(search.Body.String(), "restricted") || !strings.Contains(search.Body.String(), `"key": "beta"`) || !strings.Contains(search.Body.String(), `"total": 1`) {
		t.Fatalf("filtered generic dataset search status = %d, body = %s", search.Code, search.Body.String())
	}
}
