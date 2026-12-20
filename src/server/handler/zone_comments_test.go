package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestBINDZoneImportExportPreservesRecordComments(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "zonecomments")
	masterFile := "$ORIGIN comments.example.test.\n$TTL 300\n@ IN SOA ns.comments.example.test. hostmaster.comments.example.test. 2026121501 3600 600 1209600 300\n@ IN NS ns.comments.example.test. ; authoritative nameserver\nwww IN A 192.0.2.80 ; web host comment\n"
	body, err := json.Marshal(zoneImportInput{Name: "comments.example.test", MasterFile: masterFile})
	if err != nil {
		t.Fatalf("marshal BIND import: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/zonecomments/zones/import", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("import zone: status = %d (%s)", response.Code, response.Body.String())
	}
	var imported struct {
		Data struct {
			Zone struct {
				ID int64 `json:"id"`
			} `json:"zone"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &imported); err != nil {
		t.Fatalf("decode imported zone: %v", err)
	}
	export := httptest.NewRequest(http.MethodGet, ts.base+"/orgs/zonecomments/zones/"+strconv.FormatInt(imported.Data.Zone.ID, 10)+"/export?format=bind", nil)
	export.AddCookie(cookie)
	exported := httptest.NewRecorder()
	ts.mux.ServeHTTP(exported, export)
	if exported.Code != http.StatusOK {
		t.Fatalf("export zone: status = %d (%s)", exported.Code, exported.Body.String())
	}
	for _, comment := range []string{"; authoritative nameserver", "; web host comment"} {
		if !strings.Contains(exported.Body.String(), comment) {
			t.Errorf("BIND export omitted %q: %s", comment, exported.Body.String())
		}
	}
}

func TestNormalizeBINDCommentKeepsExportOnOneLine(t *testing.T) {
	comment := normalizeBINDComment("; safe comment\n@ IN A 192.0.2.1")
	if strings.ContainsAny(comment, "\r\n") {
		t.Fatalf("normalized comment contains a line break: %q", comment)
	}
}
