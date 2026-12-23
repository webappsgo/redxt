package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/model"
)

func TestOrgListUsesStandardPagination(t *testing.T) {
	ts := newTestServer(t)
	owner := ts.account(t, "orglistpage")
	response := ts.do(t, http.MethodGet, ts.base+"/orgs?page=1&limit=1", nil, owner)
	if response.Code != http.StatusOK {
		t.Fatalf("organization list status = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		OK         bool  `json:"ok"`
		Data       []any `json:"data"`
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
	if !body.OK || len(body.Data) != 1 || body.Pagination.Page != 1 || body.Pagination.Limit != 1 || body.Pagination.Total != 1 || body.Pagination.Pages != 1 {
		t.Fatalf("organization list = %+v", body)
	}
	members := ts.do(t, http.MethodGet, ts.base+"/orgs/orglistpage/members?page=1&limit=1", nil, owner)
	if members.Code != http.StatusOK || !strings.Contains(members.Body.String(), `"pagination"`) || !strings.Contains(members.Body.String(), `"pages": 1`) {
		t.Fatalf("organization member list status/body = %d/%s", members.Code, members.Body.String())
	}
}

func TestOrgAuditAPIUsesStandardPagination(t *testing.T) {
	ts := newTestServer(t)
	owner := ts.account(t, "orgauditpage")
	account, _, err := ts.svc.ResolveSession(context.Background(), owner.Value)
	if err != nil {
		t.Fatal(err)
	}
	access, err := ts.svc.AccessBySlug(context.Background(), "orgauditpage", account.ID)
	if err != nil {
		t.Fatal(err)
	}
	data := ts.svc.Store()
	for _, event := range []string{"test.first", "test.second"} {
		if err := data.RecordOrgAudit(context.Background(), model.AuditEntry{SubjectID: access.Org.ID, Event: event, ActorType: "user", ActorID: account.ID}); err != nil {
			t.Fatal(err)
		}
	}
	response := ts.do(t, http.MethodGet, ts.base+"/orgs/orgauditpage/audit?page=1&limit=1", nil, owner)
	if response.Code != http.StatusOK {
		t.Fatalf("audit list status = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		OK         bool  `json:"ok"`
		Data       []any `json:"data"`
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
	if !body.OK || body.Pagination.Page != 1 || body.Pagination.Limit != 1 || body.Pagination.Total < 2 || len(body.Data) != 1 {
		t.Fatalf("audit response = %+v", body)
	}
	if body.Pagination.Pages != body.Pagination.Total {
		t.Fatalf("one-item page count = %d, want %d", body.Pagination.Pages, body.Pagination.Total)
	}
	secondPage := ts.do(t, http.MethodGet, ts.base+"/orgs/orgauditpage/audit?page=2&limit=1", nil, owner)
	if secondPage.Code != http.StatusOK {
		t.Fatalf("second audit page status/body = %d/%s", secondPage.Code, secondPage.Body.String())
	}
	if err := json.Unmarshal(secondPage.Body.Bytes(), &body); err != nil || !body.OK || len(body.Data) != 1 || body.Pagination.Page != 2 || body.Pagination.Limit != 1 || body.Pagination.Total < 2 {
		t.Fatalf("second audit page = %+v, decode error = %v", body, err)
	}
}
