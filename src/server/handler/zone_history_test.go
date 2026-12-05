package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestZoneHistoryAPIListsReadsRestoresAndScopesVersions(t *testing.T) {
	ts := newTestServer(t)
	owner := ts.account(t, "historyapi")
	other := ts.account(t, "historyapiother")

	create := func(cookie *http.Cookie, org, zoneName string) int64 {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/"+org+"/zones", strings.NewReader(`{"name":"`+zoneName+`"}`))
		request.Header.Set("Content-Type", "application/json")
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		ts.mux.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("create zone: status = %d (%s)", response.Code, response.Body.String())
		}
		var created struct {
			Data struct {
				Zone struct {
					ID int64 `json:"id"`
				} `json:"zone"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
			t.Fatalf("decode zone response: %v (%s)", err, response.Body.String())
		}
		return created.Data.Zone.ID
	}

	zoneID := create(owner, "historyapi", "history.example.test")
	otherZoneID := create(other, "historyapiother", "other.example.test")
	zonePath := fmt.Sprintf("/orgs/historyapi/zones/%d", zoneID)
	otherZonePath := fmt.Sprintf("/orgs/historyapiother/zones/%d", otherZoneID)
	add := httptest.NewRequest(http.MethodPost, ts.base+zonePath+"/records", strings.NewReader(`{"name":"www","type":"A","rdata":"192.0.2.9"}`))
	add.Header.Set("Content-Type", "application/json")
	add.AddCookie(owner)
	addResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(addResponse, add)
	if addResponse.Code != http.StatusOK {
		t.Fatalf("create record: status = %d (%s)", addResponse.Code, addResponse.Body.String())
	}

	historyPath := ts.base + zonePath + "/history"
	history := ts.do(t, http.MethodGet, historyPath, nil, owner)
	if history.Code != http.StatusOK {
		t.Fatalf("list history: status = %d (%s)", history.Code, history.Body.String())
	}
	var listed struct {
		Data []struct {
			ID      int64  `json:"id"`
			Summary string `json:"summary"`
			Content string `json:"content"`
		} `json:"data"`
	}
	if err := json.Unmarshal(history.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode history: %v (%s)", err, history.Body.String())
	}
	if len(listed.Data) != 2 || listed.Data[0].ID <= listed.Data[1].ID {
		t.Fatalf("history order/length = %+v, want two versions newest first", listed.Data)
	}
	if listed.Data[0].Content != "" || listed.Data[0].Summary == "" {
		t.Fatalf("list version detail fields = %+v, want summary without content", listed.Data[0])
	}

	versionPath := fmt.Sprintf("%s/%d", historyPath, listed.Data[1].ID)
	detail := ts.do(t, http.MethodGet, versionPath, nil, owner)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "$ORIGIN history.example.test.") || !strings.Contains(detail.Body.String(), `"diff"`) {
		t.Fatalf("read history version: status = %d (%s)", detail.Code, detail.Body.String())
	}
	foreign := ts.do(t, http.MethodGet, ts.base+otherZonePath+"/history/"+fmt.Sprint(listed.Data[1].ID), nil, other)
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("cross-zone version read status = %d, want 404 (%s)", foreign.Code, foreign.Body.String())
	}

	restorePath := fmt.Sprintf("%s/%d/restore", historyPath, listed.Data[1].ID)
	restored := ts.do(t, http.MethodPost, restorePath, nil, owner)
	if restored.Code != http.StatusOK {
		t.Fatalf("restore history version: status = %d (%s)", restored.Code, restored.Body.String())
	}
	updated := ts.do(t, http.MethodGet, historyPath, nil, owner)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"id"`) {
		t.Fatalf("list restored history: status = %d (%s)", updated.Code, updated.Body.String())
	}
}
