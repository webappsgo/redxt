package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/service"
)

func TestOrgBlocklistRoutesEnforceOrganizationRoles(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	if err := database.EnsureOrgBlocklistsSchema(ctx, ts.db); err != nil {
		t.Fatalf("EnsureOrgBlocklistsSchema: %v", err)
	}

	ownerSession := ts.account(t, "orgblocklistowner")
	owner, _, err := ts.svc.ResolveSession(ctx, ownerSession.Value)
	if err != nil {
		t.Fatalf("resolve owner session: %v", err)
	}
	ownerAccess, err := ts.svc.AccessBySlug(ctx, "orgblocklistowner", owner.ID)
	if err != nil {
		t.Fatalf("resolve owner organization: %v", err)
	}
	ownerToken, err := ts.svc.IssueToken(ctx, owner.ID, service.IssueTokenInput{
		Name: "blocklist-owner", OrgID: ownerAccess.Org.ID, Role: "owner",
	})
	if err != nil {
		t.Fatalf("issue owner token: %v", err)
	}

	memberToken, err := ts.svc.IssueToken(ctx, owner.ID, service.IssueTokenInput{
		Name: "blocklist-viewer", OrgID: ownerAccess.Org.ID, Role: "viewer",
	})
	if err != nil {
		t.Fatalf("issue viewer token: %v", err)
	}

	otherSession := ts.account(t, "orgblocklistother")
	other, _, err := ts.svc.ResolveSession(ctx, otherSession.Value)
	if err != nil {
		t.Fatalf("resolve other session: %v", err)
	}
	otherAccess, err := ts.svc.AccessBySlug(ctx, "orgblocklistother", other.ID)
	if err != nil {
		t.Fatalf("resolve other organization: %v", err)
	}
	otherToken, err := ts.svc.IssueToken(ctx, other.ID, service.IssueTokenInput{
		Name: "other-owner", OrgID: otherAccess.Org.ID, Role: "owner",
	})
	if err != nil {
		t.Fatalf("issue other owner token: %v", err)
	}

	collection := ts.base + "/orgs/orgblocklistowner/blocklists"
	created := doOrgBlocklistJSON(ts, http.MethodPost, collection,
		`{"url":"https://feeds.example.test/list","type":"domain","format":"auto","policy_scope":{"zones":[]}}`,
		ownerToken.Secret)
	if created.Code != http.StatusOK {
		t.Fatalf("create status = %d: %s", created.Code, created.Body.String())
	}
	var envelope struct {
		OK   bool `json:"ok"`
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &envelope); err != nil || !envelope.OK || envelope.Data.ID < 1 {
		t.Fatalf("create response = %s, error = %v", created.Body.String(), err)
	}
	itemPath := collection + "/" + strconv.FormatInt(envelope.Data.ID, 10)

	for _, request := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{name: "list", method: http.MethodGet, path: collection},
		{name: "read", method: http.MethodGet, path: itemPath},
	} {
		response := doOrgBlocklistJSON(ts, request.method, request.path, request.body, memberToken.Secret)
		if response.Code != http.StatusOK {
			t.Errorf("viewer %s status = %d: %s", request.name, response.Code, response.Body.String())
		}
		if request.name == "list" && (!strings.Contains(response.Body.String(), `"page": 1`) || !strings.Contains(response.Body.String(), `"limit": 250`) || !strings.Contains(response.Body.String(), `"total": 1`) || !strings.Contains(response.Body.String(), `"pages": 1`)) {
			t.Errorf("viewer list lacks standard pagination: %s", response.Body.String())
		}
	}
	for _, request := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{name: "create", method: http.MethodPost, path: collection, body: `{"url":"https://feeds.example.test/other","type":"domain"}`},
		{name: "update", method: http.MethodPatch, path: itemPath, body: `{"enabled":false}`},
		{name: "delete", method: http.MethodDelete, path: itemPath},
	} {
		response := doOrgBlocklistJSON(ts, request.method, request.path, request.body, memberToken.Secret)
		if response.Code != http.StatusForbidden {
			t.Errorf("viewer %s status = %d, want 403: %s", request.name, response.Code, response.Body.String())
		}
	}

	foreignRead := doOrgBlocklistJSON(ts, http.MethodGet,
		ts.base+"/orgs/orgblocklistowner/blocklists/"+strconv.FormatInt(envelope.Data.ID, 10), "", otherToken.Secret)
	if foreignRead.Code != http.StatusNotFound {
		t.Fatalf("cross-org read status = %d, want 404: %s", foreignRead.Code, foreignRead.Body.String())
	}

	updated := doOrgBlocklistJSON(ts, http.MethodPatch, itemPath, `{"enabled":false}`, ownerToken.Secret)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"enabled": false`) {
		t.Fatalf("owner update status/body = %d/%s", updated.Code, updated.Body.String())
	}
	deleted := doOrgBlocklistJSON(ts, http.MethodDelete, itemPath, "", ownerToken.Secret)
	if deleted.Code != http.StatusOK || !strings.Contains(deleted.Body.String(), `"deleted": true`) {
		t.Fatalf("owner delete status/body = %d/%s", deleted.Code, deleted.Body.String())
	}
}

func doOrgBlocklistJSON(ts *testServer, method, path, body, bearer string) *httptest.ResponseRecorder {
	var request *http.Request
	if body == "" {
		request = httptest.NewRequest(method, path, nil)
	} else {
		request = httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+bearer)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	return response
}
