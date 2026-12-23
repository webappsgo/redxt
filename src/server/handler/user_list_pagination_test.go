package handler

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestUserListRoutesUseStandardPagination(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "userlistpage")
	for _, path := range []string{
		ts.base + "/users/security/passkeys?page=1&limit=1",
		ts.base + "/users/notifications?page=1&limit=1",
		ts.base + "/users/tokens?page=1&limit=1",
		ts.base + "/server/preferences/tokens?page=1&limit=1",
	} {
		t.Run(path, func(t *testing.T) {
			response := ts.do(t, http.MethodGet, path, nil, session)
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", response.Code, response.Body.String())
			}
			var body struct {
				OK         bool            `json:"ok"`
				Data       json.RawMessage `json:"data"`
				Pagination listPagination  `json:"pagination"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if !body.OK || len(body.Data) == 0 || body.Pagination.Page != 1 || body.Pagination.Limit != 1 || body.Pagination.Total < 0 || body.Pagination.Pages != body.Pagination.Total {
				t.Fatalf("response = %+v", body)
			}
		})
	}
}
