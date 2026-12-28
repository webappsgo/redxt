package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/store"
	"github.com/webappsgo/redxt/src/service"
)

func TestOrgDHCPScopeAPIIsScopedValidatedAndPaginated(t *testing.T) {
	ts := newTestServer(t)
	owner := ts.account(t, "dhcpapiowner")
	other := ts.account(t, "dhcpapiother")
	base := ts.base + "/orgs/dhcpapiowner/dhcp/scopes"

	created := doOrgDHCPJSON(ts, http.MethodPost, base,
		`{"family":"ipv4","subnet":"192.0.2.0/24","pool_start":"192.0.2.10","pool_end":"192.0.2.30","server_assignments":[{"node_id":"node-a","site_id":"site-a","interface_name":"eth0","server_address":"192.0.2.2"}],"relay":{},"client_options":{},"dns_update_policy":{}}`, owner)
	if created.Code != http.StatusOK {
		t.Fatalf("create scope status = %d: %s", created.Code, created.Body.String())
	}
	var scopeResponse struct {
		Data store.OrgDHCPScope `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &scopeResponse); err != nil || scopeResponse.Data.ID < 1 {
		t.Fatalf("decode created scope: id=%d error=%v body=%s", scopeResponse.Data.ID, err, created.Body.String())
	}
	scopeID := scopeResponse.Data.ID
	var assignments []map[string]string
	if err := json.Unmarshal(scopeResponse.Data.ServerAssignments, &assignments); err != nil || len(assignments) != 1 || assignments[0]["node_id"] != "node-a" {
		t.Fatalf("created server assignments = %s (error %v)", scopeResponse.Data.ServerAssignments, err)
	}

	list := doOrgDHCPJSON(ts, http.MethodGet, base+"?page=1&limit=10", "", owner)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"total": 1`) {
		t.Fatalf("list scopes status/body = %d/%s", list.Code, list.Body.String())
	}
	detailPath := base + "/" + fmt.Sprint(scopeID)
	detail := doOrgDHCPJSON(ts, http.MethodGet, detailPath, "", owner)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), `"subnet": "192.0.2.0/24"`) {
		t.Fatalf("read scope status/body = %d/%s", detail.Code, detail.Body.String())
	}
	foreign := doOrgDHCPJSON(ts, http.MethodGet, detailPath, "", other)
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("cross-org scope status = %d, want 404: %s", foreign.Code, foreign.Body.String())
	}
	invalid := doOrgDHCPJSON(ts, http.MethodPost, base,
		`{"family":"ipv4","subnet":"192.0.2.0/24","pool_start":"192.0.3.10","pool_end":"192.0.3.30"}`, owner)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("out-of-subnet pool status = %d, want 422: %s", invalid.Code, invalid.Body.String())
	}

	lease, err := store.New(ts.db).CreateOrgDHCPLease(context.Background(), store.OrgDHCPLease{
		OrgID: scopeResponse.Data.OrgID, ScopeID: scopeID, ClientIdentifier: "duid:test-client",
		Address: "192.0.2.11", Hostname: "test-client", State: "active", StartsAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("create lease fixture: %v", err)
	}
	leasesPath := ts.base + "/orgs/dhcpapiowner/dhcp/leases?scope_id=" + fmt.Sprint(scopeID) + "&state=active"
	leases := doOrgDHCPJSON(ts, http.MethodGet, leasesPath, "", owner)
	if leases.Code != http.StatusOK || !strings.Contains(leases.Body.String(), lease.Address) || !strings.Contains(leases.Body.String(), `"total": 1`) {
		t.Fatalf("filtered lease list status/body = %d/%s", leases.Code, leases.Body.String())
	}
	duplicateFilter := doOrgDHCPJSON(ts, http.MethodGet, leasesPath+"&state=released", "", owner)
	if duplicateFilter.Code != http.StatusBadRequest {
		t.Fatalf("duplicate lease-state filter status = %d, want 400", duplicateFilter.Code)
	}
}

func TestDHCPLeaseListRequiresNarrowTokenCapability(t *testing.T) {
	var operationID string
	var leaseListOperation = struct {
		Method string
		ID     string
	}{}
	for _, route := range apiRoutes() {
		if route.op.ID == "orgs.dhcp.leases.list" {
			leaseListOperation.Method = route.op.Method
			leaseListOperation.ID = route.op.ID
			operationID = route.op.ID
			break
		}
	}
	if operationID == "" {
		t.Fatal("DHCP lease-list operation is not registered")
	}
	var operationFound bool
	for _, route := range apiRoutes() {
		if route.op.ID != operationID {
			continue
		}
		operationFound = true
		if tokenScopeAllows(route.op, middleware.AuthInfo{TokenOwnerType: "user", TokenScope: "read", TokenCapability: service.CapabilityDHCPLeasesRead}) {
			continue
		}
		t.Fatal("read token with dhcp:leases:read capability was rejected")
	}
	if !operationFound || leaseListOperation.Method != http.MethodGet {
		t.Fatalf("DHCP lease-list operation metadata = %+v", leaseListOperation)
	}
	for _, capability := range []string{"", "records:write"} {
		for _, route := range apiRoutes() {
			if route.op.ID == operationID && tokenScopeAllows(route.op, middleware.AuthInfo{
				TokenOwnerType: "user", TokenScope: "read", TokenCapability: capability,
			}) {
				t.Fatalf("lease read accepted capability %q", capability)
			}
		}
	}
}

func doOrgDHCPJSON(ts *testServer, method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	var request *http.Request
	if body == "" {
		request = httptest.NewRequest(method, path, nil)
	} else {
		request = httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
	}
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	return response
}
