package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/service"
)

func TestDDNSHostAPIManagesCNAMEAlias(t *testing.T) {
	ts := newTestServer(t)
	ts.account(t, "ddnscnameapi")
	ctx := context.Background()
	var userID int64
	if err := ts.db.QueryRowContext(ctx, `SELECT id FROM users WHERE username = ?`, "ddnscnameapi").Scan(&userID); err != nil {
		t.Fatalf("read user ID: %v", err)
	}
	org, err := ts.svc.CreateOrg(ctx, userID, service.CreateOrgInput{Slug: "ddns-cname-api", Name: "DDNS CNAME API"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	zone, err := ts.svc.CreateZone(ctx, org.ID, userID, service.ZoneInput{Name: "api.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err := ts.svc.Store().VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	ts.handler.config.Server.Features.DDNS.ParentZones = []string{"api.example.test"}
	issued, err := ts.svc.IssueToken(ctx, userID, service.IssueTokenInput{OrgID: org.ID, Name: "ddns-cname-api"})
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}

	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/"+org.Slug+"/ddns/hosts", strings.NewReader(
		`{"hostname":"node.api.example.test","cname_alias":"front.api.example.test"}`,
	))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+issued.Secret)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("create response = %d, body=%s", response.Code, response.Body.String())
	}
	var created struct {
		OK   bool `json:"ok"`
		Data struct {
			Host struct {
				ID         int64  `json:"id"`
				CNAMEAlias string `json:"cname_alias"`
			} `json:"host"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if !created.OK || created.Data.Host.ID < 1 || created.Data.Host.CNAMEAlias != "front.api.example.test." {
		t.Fatalf("created host response = %#v", created)
	}

	list := httptest.NewRequest(http.MethodGet, ts.base+"/orgs/"+org.Slug+"/ddns/hosts?page=1&limit=1", nil)
	list.Header.Set("Authorization", "Bearer "+issued.Secret)
	listResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(listResponse, list)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), `"page": 1`) ||
		!strings.Contains(listResponse.Body.String(), `"limit": 1`) || !strings.Contains(listResponse.Body.String(), `"total": 1`) ||
		!strings.Contains(listResponse.Body.String(), `"pages": 1`) {
		t.Fatalf("list response = %d, body=%s", listResponse.Code, listResponse.Body.String())
	}

	patch := httptest.NewRequest(http.MethodPatch,
		ts.base+"/orgs/"+org.Slug+"/ddns/hosts/"+strconv.FormatInt(created.Data.Host.ID, 10),
		strings.NewReader(`{"cname_alias":"edge.api.example.test"}`))
	patch.Header.Set("Content-Type", "application/json")
	patch.Header.Set("Authorization", "Bearer "+issued.Secret)
	patchResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(patchResponse, patch)
	if patchResponse.Code != http.StatusOK || !strings.Contains(patchResponse.Body.String(), `"cname_alias": "edge.api.example.test."`) {
		t.Fatalf("patch response = %d, body=%s", patchResponse.Code, patchResponse.Body.String())
	}
}
