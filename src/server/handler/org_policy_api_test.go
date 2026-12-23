package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/webappsgo/redxt/src/database"
)

func TestOrgDNSPolicyListUsesStandardPagination(t *testing.T) {
	ts := newTestServer(t)
	if err := database.EnsureOrgPoliciesSchema(context.Background(), ts.db); err != nil {
		t.Fatalf("EnsureOrgPoliciesSchema: %v", err)
	}
	owner := ts.account(t, "orgpolicypage")
	response := ts.do(t, http.MethodGet, ts.base+"/orgs/orgpolicypage/policies?page=1&limit=10", nil, owner)
	if response.Code != http.StatusOK {
		t.Fatalf("policy list status = %d: %s", response.Code, response.Body.String())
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
	if !body.OK || len(body.Data) != 0 || body.Pagination.Page != 1 || body.Pagination.Limit != 10 || body.Pagination.Total != 0 || body.Pagination.Pages != 0 {
		t.Fatalf("policy list = %+v", body)
	}
}
