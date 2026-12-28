package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBINDZoneImportResolvesCallerSuppliedIncludeFiles(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "zoneinclude")
	master := "$ORIGIN include.example.test.\n$TTL 300\n@ IN SOA ns.include.example.test. hostmaster.include.example.test. 2026121501 3600 600 1209600 300\n$INCLUDE records/hosts.zone\n"
	body := map[string]any{
		"name":        "include.example.test",
		"master_file": master,
		"include_files": []map[string]string{{
			"path":    "records/hosts.zone",
			"content": "@ IN NS ns.include.example.test.\nns IN A 192.0.2.53 ; from included file\nwww IN A 192.0.2.80\n",
		}},
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal import: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/zoneinclude/zones/import", strings.NewReader(string(encoded)))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("import with supplied include: status = %d (%s)", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			RecordCount int `json:"record_count"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode import response: %v", err)
	}
	if result.Data.RecordCount != 3 {
		t.Fatalf("imported record count = %d, want 3", result.Data.RecordCount)
	}
}

func TestBINDZoneImportRejectsUnsafeIncludePath(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "unsafezoneinclude")
	master := "$ORIGIN unsafe.example.test.\n$TTL 300\n@ IN SOA ns.unsafe.example.test. hostmaster.unsafe.example.test. 2026121501 3600 600 1209600 300\n$INCLUDE ../must-not-leak\n"
	encoded, err := json.Marshal(map[string]any{
		"name":        "unsafe.example.test",
		"master_file": master,
		"include_files": []map[string]string{{
			"path":    "../must-not-leak",
			"content": "credential-looking-content",
		}},
	})
	if err != nil {
		t.Fatalf("marshal import: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/unsafezoneinclude/zones/import", strings.NewReader(string(encoded)))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unsafe include import: status = %d (%s), want 422", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "credential-looking-content") {
		t.Fatal("unsafe include error exposed include file content")
	}
}
