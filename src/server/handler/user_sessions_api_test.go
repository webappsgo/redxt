package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/redxt/src/service"
)

func TestUserSecuritySessionsListUsesStandardPagination(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "sessionapi")
	response := ts.do(t, http.MethodGet, ts.base+"/users/security/sessions?page=1&limit=1", nil, cookie)
	if response.Code != http.StatusOK {
		t.Fatalf("list sessions status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Data       []map[string]any `json:"data"`
		Pagination struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Pages int `json:"pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Data) != 1 || result.Pagination.Page != 1 || result.Pagination.Limit != 1 ||
		result.Pagination.Total != 1 || result.Pagination.Pages != 1 {
		t.Fatalf("session list pagination = %+v, data = %+v", result.Pagination, result.Data)
	}
	item := result.Data[0]
	wantKeys := []string{"session_id", "created_at", "last_seen_at", "ip", "user_agent", "source", "current"}
	if len(item) != len(wantKeys) {
		t.Fatalf("session item has fields %v, want exactly %v", item, wantKeys)
	}
	for _, key := range wantKeys {
		if _, ok := item[key]; !ok {
			t.Fatalf("session item missing %q: %v", key, item)
		}
	}
	if item["current"] != true || item["source"] != "local" {
		t.Fatalf("current session item = %v", item)
	}
	sessionID, ok := item["session_id"].(string)
	if !ok || sessionID == "" {
		t.Fatalf("session_id = %v, want a non-empty opaque string", item["session_id"])
	}
}

func TestUserSecuritySessionsBearerHasNoCurrentSession(t *testing.T) {
	ts := newTestServer(t)
	ts.account(t, "sessionbearer")
	var userID int64
	if err := ts.db.QueryRow(`SELECT id FROM users WHERE username = ?`, "sessionbearer").Scan(&userID); err != nil {
		t.Fatalf("read account id: %v", err)
	}
	access, err := ts.svc.AccessBySlug(context.Background(), "sessionbearer", userID)
	if err != nil {
		t.Fatalf("resolve personal organization: %v", err)
	}
	issued, err := ts.svc.IssueToken(context.Background(), userID, service.IssueTokenInput{
		Name: "session-reader", OrgID: access.Org.ID, Role: "viewer", Scope: "read",
	})
	if err != nil {
		t.Fatalf("issue read token: %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, ts.base+"/users/security/sessions", nil)
	request.Header.Set("Authorization", "Bearer "+issued.Secret)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("list sessions with bearer token = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Data []struct {
			Current bool `json:"current"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Data) == 0 {
		t.Fatal("bearer-authenticated session list returned no browser sessions")
	}
	for index, session := range result.Data {
		if session.Current {
			t.Errorf("session %d is marked current for a bearer-token request", index)
		}
	}
}
