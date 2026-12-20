package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestZoneHistoryWebPagesAndRestore(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "historyowner")

	requestJSON := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		ts.mux.ServeHTTP(rec, req)
		return rec
	}
	zoneResponse := requestJSON(ts.base+"/orgs/historyowner/zones", `{"name":"history.example.test"}`)
	if zoneResponse.Code != http.StatusOK {
		t.Fatalf("create zone: status = %d (%s)", zoneResponse.Code, zoneResponse.Body.String())
	}
	var created struct {
		Data struct {
			Zone struct {
				ID int64 `json:"id"`
			} `json:"zone"`
		} `json:"data"`
	}
	if err := json.Unmarshal(zoneResponse.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created zone: %v (%s)", err, zoneResponse.Body.String())
	}
	zoneID := created.Data.Zone.ID
	if zoneID == 0 {
		t.Fatalf("created zone ID = 0")
	}

	zonePath := "/orgs/historyowner/zones/" + strconv.FormatInt(zoneID, 10)
	historyPath := zonePath + "/history"
	addRecord := requestJSON(ts.base+"/orgs/historyowner/zones/"+strconv.FormatInt(zoneID, 10)+"/records",
		`{"name":"www","type":"A","rdata":"192.0.2.25"}`)
	if addRecord.Code != http.StatusOK {
		t.Fatalf("create zone record: status = %d (%s)", addRecord.Code, addRecord.Body.String())
	}

	history := ts.do(t, http.MethodGet, historyPath, nil, cookie)
	if history.Code != http.StatusOK || !strings.Contains(history.Body.String(), "Zone history") || !strings.Contains(history.Body.String(), `<time datetime="`) {
		t.Fatalf("history page = %d (%s)", history.Code, history.Body.String())
	}
	versionIDs := regexp.MustCompile(`/history/([0-9]+)`).FindAllStringSubmatch(history.Body.String(), -1)
	if len(versionIDs) < 2 {
		t.Fatalf("history page lists fewer than two versions: %s", history.Body.String())
	}
	versionPath := zonePath + "/history/1"
	detail := ts.do(t, http.MethodGet, versionPath, nil, cookie)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "$ORIGIN history.example.test.") || !strings.Contains(detail.Body.String(), `name="confirm"`) || !strings.Contains(detail.Body.String(), `<time datetime="`) {
		t.Fatalf("version detail page = %d (%s)", detail.Code, detail.Body.String())
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([^\"]+)"`).FindStringSubmatch(detail.Body.String())
	if len(csrf) != 2 {
		t.Fatalf("restore form has no CSRF token: %s", detail.Body.String())
	}

	outsider := ts.account(t, "historyoutsider")
	denied := ts.do(t, http.MethodGet, historyPath, nil, outsider)
	if denied.Code != http.StatusNotFound {
		t.Fatalf("other user's history page status = %d, want 404", denied.Code)
	}

	form := url.Values{"csrf_token": {csrf[1]}, "confirm": {"restore"}}
	postCookies := append([]*http.Cookie{cookie}, detail.Result().Cookies()...)
	restored := ts.do(t, http.MethodPost, zonePath+"/history/1/restore", form, postCookies...)
	if restored.Code != http.StatusSeeOther {
		t.Fatalf("restore form status = %d, want 303 (%s)", restored.Code, restored.Body.String())
	}
	result := ts.do(t, http.MethodGet, historyPath+"?restored=1", nil, cookie)
	if result.Code != http.StatusOK || !strings.Contains(result.Body.String(), "The selected zone content was restored") {
		t.Fatalf("restore result page = %d (%s)", result.Code, result.Body.String())
	}
}
