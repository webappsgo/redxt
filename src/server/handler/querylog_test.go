package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/service"
)

func TestZoneQueryLogAPIIsOrgScopedFilteredAndPaged(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "querylogowner")
	account, _, err := ts.svc.ResolveSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	access, err := ts.svc.AccessBySlug(context.Background(), "querylogowner", account.ID)
	if err != nil {
		t.Fatal(err)
	}
	zone, err := ts.svc.CreateZone(context.Background(), access.Org.ID, account.ID, service.ZoneInput{Name: "query.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	createdAt := time.Now().UTC().Add(-time.Minute)
	_, err = database.ExecContext(context.Background(), ts.db, database.TimeoutWrite,
		`INSERT INTO query_logs (org_id, zone_id, client_ip, transport, qname, qtype,
		 rcode, answer_count, policy_hit, dnssec_status, cache_hit, latency_us, created_at, retention_until)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		access.Org.ID, zone.ID, "192.0.2.0/24", "do53", "www.example.test.", "A", "NOERROR", 1,
		"allowed", "secure", 1, 950, database.FormatTime(createdAt), database.FormatTime(time.Now().UTC().Add(time.Hour)))
	if err != nil {
		t.Fatalf("insert query log: %v", err)
	}
	query := url.Values{
		"qname": {"WWW.Example.Test"}, "qtype": {"a"}, "transport": {"DO53"}, "page": {"1"}, "limit": {"1"},
		"since": {time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)},
		"until": {time.Now().UTC().Add(time.Hour).Format(time.RFC3339)},
	}
	response := ts.do(t, http.MethodGet,
		ts.base+"/orgs/querylogowner/zones/"+strconv.FormatInt(zone.ID, 10)+"/query-log?"+query.Encode(), nil, cookie)
	if response.Code != http.StatusOK {
		t.Fatalf("query-log status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Data []struct {
			QName    string `json:"qname"`
			ClientIP string `json:"client_ip"`
			CacheHit bool   `json:"cache_hit"`
		} `json:"data"`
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
	if len(result.Data) != 1 || result.Data[0].QName != "www.example.test." ||
		result.Data[0].ClientIP != "192.0.2.0/24" || !result.Data[0].CacheHit ||
		result.Pagination.Page != 1 || result.Pagination.Limit != 1 || result.Pagination.Total != 1 || result.Pagination.Pages != 1 {
		t.Fatalf("query-log response = %+v", result)
	}
	analyticsQuery := url.Values{
		"since": {time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)},
		"until": {time.Now().UTC().Add(time.Hour).Format(time.RFC3339)},
	}
	analytics := ts.do(t, http.MethodGet, ts.base+"/orgs/querylogowner/analytics?"+analyticsQuery.Encode(), nil, cookie)
	if analytics.Code != http.StatusOK {
		t.Fatalf("organization analytics status = %d: %s", analytics.Code, analytics.Body.String())
	}
	var analyticsResult struct {
		Data struct {
			QueryCount       int64   `json:"query_count"`
			AverageLatencyUS float64 `json:"average_latency_us"`
		} `json:"data"`
	}
	if err := json.Unmarshal(analytics.Body.Bytes(), &analyticsResult); err != nil {
		t.Fatal(err)
	}
	if analyticsResult.Data.QueryCount != 1 || analyticsResult.Data.AverageLatencyUS != 950 {
		t.Fatalf("organization analytics data = %+v, want one query at 950 microseconds", analyticsResult.Data)
	}
	badTime := ts.do(t, http.MethodGet,
		ts.base+"/orgs/querylogowner/zones/"+strconv.FormatInt(zone.ID, 10)+"/query-log?since=not-a-time", nil, cookie)
	if badTime.Code != http.StatusBadRequest {
		t.Fatalf("invalid since status = %d, want 400", badTime.Code)
	}
	duplicate := ts.do(t, http.MethodGet,
		ts.base+"/orgs/querylogowner/zones/"+strconv.FormatInt(zone.ID, 10)+"/query-log?qtype=A&qtype=AAAA", nil, cookie)
	if duplicate.Code != http.StatusBadRequest {
		t.Fatalf("duplicate filter status = %d, want 400", duplicate.Code)
	}
}

func TestOrganizationSessionsListAndOwnerProtection(t *testing.T) {
	ts := newTestServer(t)
	ownerCookie := ts.account(t, "sessionowner")
	owner, _, err := ts.svc.ResolveSession(context.Background(), ownerCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	access, err := ts.svc.AccessBySlug(context.Background(), "sessionowner", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	adminCookie := ts.account(t, "sessionpeer")
	admin, _, err := ts.svc.ResolveSession(context.Background(), adminCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.db.ExecContext(context.Background(), `INSERT INTO organization_members (org_id, user_id, role) VALUES (?, ?, 'admin')`, access.Org.ID, admin.ID); err != nil {
		t.Fatalf("add organization admin: %v", err)
	}

	path := ts.base + "/orgs/sessionowner/security/sessions"
	response := ts.do(t, http.MethodGet, path+"?page=1&limit=1", nil, adminCookie)
	if response.Code != http.StatusOK {
		t.Fatalf("list organization sessions status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Data []struct {
			ID     string `json:"session_id"`
			UserID int64  `json:"user_id"`
		} `json:"data"`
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
		result.Pagination.Total != 2 || result.Pagination.Pages != 2 {
		t.Fatalf("first page = %+v, pagination = %+v", result.Data, result.Pagination)
	}
	response = ts.do(t, http.MethodGet, path+"?page=2&limit=1", nil, adminCookie)
	if response.Code != http.StatusOK {
		t.Fatalf("second page status = %d: %s", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Data) != 1 || result.Pagination.Page != 2 {
		t.Fatalf("second page = %+v, pagination = %+v", result.Data, result.Pagination)
	}

	var ownerSessionID, peerSessionID string
	for _, page := range []int{1, 2} {
		response = ts.do(t, http.MethodGet, path+"?page="+strconv.Itoa(page)+"&limit=1", nil, adminCookie)
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if len(result.Data) == 1 && result.Data[0].UserID == owner.ID {
			ownerSessionID = result.Data[0].ID
		}
		if len(result.Data) == 1 && result.Data[0].UserID == admin.ID {
			peerSessionID = result.Data[0].ID
		}
	}
	if ownerSessionID == "" || peerSessionID == "" {
		t.Fatalf("organization inventory missing sessions: owner=%q peer=%q", ownerSessionID, peerSessionID)
	}
	response = ts.do(t, http.MethodDelete, path+"/"+ownerSessionID, nil, adminCookie)
	if response.Code != http.StatusForbidden {
		t.Fatalf("admin revoking owner session status = %d, want 403: %s", response.Code, response.Body.String())
	}
	response = ts.do(t, http.MethodDelete, path+"/"+peerSessionID, nil, ownerCookie)
	if response.Code != http.StatusOK {
		t.Fatalf("owner revoking member session status = %d: %s", response.Code, response.Body.String())
	}
	invalidPage := ts.do(t, http.MethodGet, path+"?limit=101", nil, ownerCookie)
	if invalidPage.Code != http.StatusBadRequest {
		t.Fatalf("invalid page size status = %d, want 400", invalidPage.Code)
	}
}
