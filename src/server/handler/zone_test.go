package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestZoneAndRecordAPIRoutes(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "dnsowner")
	zoneRequest := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/dnsowner/zones",
		strings.NewReader(`{"name":"example.test"}`))
	zoneRequest.Header.Set("Content-Type", "application/json")
	zoneRequest.AddCookie(cookie)
	zoneResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(zoneResponse, zoneRequest)
	if zoneResponse.Code != http.StatusOK {
		t.Fatalf("create zone: status = %d, want %d (%s)", zoneResponse.Code, http.StatusOK, zoneResponse.Body.String())
	}
	var created struct {
		Data struct {
			Zone struct {
				ID     int64  `json:"id"`
				Name   string `json:"name"`
				Status string `json:"status"`
			} `json:"zone"`
			Verification struct {
				Name  string `json:"name"`
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"verification"`
		} `json:"data"`
	}
	if err := json.Unmarshal(zoneResponse.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode zone response: %v (%s)", err, zoneResponse.Body.String())
	}
	if created.Data.Zone.ID <= 0 || created.Data.Zone.Name != "example.test." || created.Data.Zone.Status != "pending" {
		t.Fatalf("created zone = %+v, want pending example.test. zone", created.Data.Zone)
	}
	if created.Data.Verification.Name != "_verify.example.test." || created.Data.Verification.Type != "TXT" || created.Data.Verification.Value == "" {
		t.Fatalf("verification = %+v, want one-time TXT challenge", created.Data.Verification)
	}
	if strings.Contains(zoneResponse.Body.String(), "verification_token_hash") || strings.Contains(zoneResponse.Body.String(), "verification_token\":") {
		t.Fatalf("zone response contains private verification material: %s", zoneResponse.Body.String())
	}

	recordRequest := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/orgs/dnsowner/zones/%d/records", ts.base, created.Data.Zone.ID),
		strings.NewReader(`{"name":"www","type":"A","rdata":"192.0.2.10"}`))
	recordRequest.Header.Set("Content-Type", "application/json")
	recordRequest.AddCookie(cookie)
	recordResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(recordResponse, recordRequest)
	if recordResponse.Code != http.StatusOK {
		t.Fatalf("create record: status = %d, want %d (%s)", recordResponse.Code, http.StatusOK, recordResponse.Body.String())
	}
	var record struct {
		Data struct {
			Name string `json:"name"`
			Type string `json:"type"`
			TTL  uint32 `json:"ttl"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recordResponse.Body.Bytes(), &record); err != nil {
		t.Fatalf("decode record response: %v (%s)", err, recordResponse.Body.String())
	}
	if record.Data.Name != "www.example.test." || record.Data.Type != "A" || record.Data.TTL == 0 {
		t.Fatalf("created record = %+v, want normalized A record with default TTL", record.Data)
	}

	for _, format := range []struct {
		name string
		want string
	}{
		{name: "bind", want: "www.example.test. 3600 IN A 192.0.2.10"},
		{name: "json", want: `"records"`},
		{name: "csv", want: "name,type,class,ttl,rdata"},
	} {
		t.Run("export_"+format.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet,
				fmt.Sprintf("%s/orgs/dnsowner/zones/%d/export?format=%s", ts.base, created.Data.Zone.ID, format.name), nil)
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			ts.mux.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("export %s: status = %d (%s)", format.name, response.Code, response.Body.String())
			}
			if !strings.Contains(response.Body.String(), format.want) {
				t.Fatalf("export %s = %s, want %q", format.name, response.Body.String(), format.want)
			}
		})
	}
}

func TestZoneImportCreatesPendingZoneAndRecordsAtomically(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "zoneimport")
	masterFile := "$ORIGIN example.test.\n$TTL 300\n@ IN SOA ns.example.test. hostmaster.example.test. 2026112401 3600 600 1209600 300\n@ IN NS ns.example.test.\nns IN A 192.0.2.53\nwww IN A 192.0.2.80\n"
	body, err := json.Marshal(zoneImportInput{Name: "example.test", MasterFile: masterFile})
	if err != nil {
		t.Fatalf("marshal import request: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/zoneimport/zones/import", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("import zone: status = %d, want %d (%s)", response.Code, http.StatusOK, response.Body.String())
	}
	var imported struct {
		Data struct {
			Zone struct {
				ID     int64  `json:"id"`
				Name   string `json:"name"`
				Serial uint32 `json:"serial"`
				Status string `json:"status"`
			} `json:"zone"`
			Verification struct {
				Name  string `json:"name"`
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"verification"`
			RecordCount int `json:"record_count"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &imported); err != nil {
		t.Fatalf("decode import response: %v (%s)", err, response.Body.String())
	}
	if imported.Data.Zone.ID <= 0 || imported.Data.Zone.Name != "example.test." ||
		imported.Data.Zone.Serial != 2026112401 || imported.Data.Zone.Status != "pending" {
		t.Fatalf("imported zone = %+v, want pending example.test. with source serial", imported.Data.Zone)
	}
	if imported.Data.Verification.Name != "_verify.example.test." || imported.Data.Verification.Type != "TXT" || imported.Data.Verification.Value == "" {
		t.Fatalf("verification = %+v, want one-time TXT challenge", imported.Data.Verification)
	}
	if imported.Data.RecordCount != 3 {
		t.Fatalf("record_count = %d, want three non-SOA records", imported.Data.RecordCount)
	}

	listRequest := httptest.NewRequest(http.MethodGet,
		fmt.Sprintf("%s/orgs/zoneimport/zones/%d/records", ts.base, imported.Data.Zone.ID), nil)
	listRequest.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || strings.Count(listResponse.Body.String(), `"type"`) != 3 {
		t.Fatalf("imported records response: status = %d, body = %s", listResponse.Code, listResponse.Body.String())
	}
}

func TestZoneImportRejectsInvalidMasterFileBeforeCreatingZone(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "badzoneimport")
	masterFile := "$ORIGIN example.test.\n$TTL 300\n@ IN SOA ns.example.test. hostmaster.example.test. 1 3600 600 1209600 300\nwww IN A not-an-address\n"
	body, err := json.Marshal(zoneImportInput{Name: "example.test", MasterFile: masterFile})
	if err != nil {
		t.Fatalf("marshal import request: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/badzoneimport/zones/import", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid import: status = %d, want %d (%s)", response.Code, http.StatusBadRequest, response.Body.String())
	}

	listRequest := httptest.NewRequest(http.MethodGet, ts.base+"/orgs/badzoneimport/zones", nil)
	listRequest.AddCookie(cookie)
	listResponse := httptest.NewRecorder()
	ts.mux.ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || strings.Contains(listResponse.Body.String(), `"id"`) {
		t.Fatalf("zones after rejected import: status = %d, body = %s", listResponse.Code, listResponse.Body.String())
	}
}

func TestZoneWebWorkflowShowsRecoverableVerificationInstructions(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "zoneweb")
	created := ts.do(t, http.MethodPost, "/orgs/zoneweb/zones", url.Values{
		"name": {"web.example.test"},
		"kind": {"primary"},
	}, cookie)
	if created.Code != http.StatusSeeOther {
		t.Fatalf("create zone: status = %d, want %d (%s)", created.Code, http.StatusSeeOther, created.Body.String())
	}
	location := created.Header().Get("Location")
	if !strings.HasPrefix(location, "/orgs/zoneweb/zones/") {
		t.Fatalf("create zone redirect = %q, want zone detail path", location)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, location, nil)
	pageRequest.Header.Set("Accept", "text/html")
	pageRequest.AddCookie(cookie)
	page := httptest.NewRecorder()
	ts.mux.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK {
		t.Fatalf("zone detail: status = %d, want %d (%s)", page.Code, http.StatusOK, page.Body.String())
	}
	for _, want := range []string{"web.example.test.", "_verify.web.example.test.", "TXT", "Check verification"} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("zone detail missing %q", want)
		}
	}
	if strings.Contains(page.Body.String(), "verification_token_encrypted") {
		t.Error("zone detail exposes encrypted verification storage")
	}

	jsonRequest := httptest.NewRequest(http.MethodGet, location, nil)
	jsonRequest.Header.Set("Accept", "application/json")
	jsonRequest.AddCookie(cookie)
	jsonPage := httptest.NewRecorder()
	ts.mux.ServeHTTP(jsonPage, jsonRequest)
	if jsonPage.Code != http.StatusOK || jsonPage.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("zone JSON detail: status = %d, content-type = %q", jsonPage.Code, jsonPage.Header().Get("Content-Type"))
	}
	if strings.Contains(jsonPage.Body.String(), "<!DOCTYPE html") || !strings.Contains(jsonPage.Body.String(), `"name": "web.example.test."`) {
		t.Fatalf("zone JSON detail = %s, want the API zone response", jsonPage.Body.String())
	}

	textRequest := httptest.NewRequest(http.MethodGet, location, nil)
	textRequest.Header.Set("Accept", "text/plain")
	textRequest.AddCookie(cookie)
	textPage := httptest.NewRecorder()
	ts.mux.ServeHTTP(textPage, textRequest)
	if textPage.Code != http.StatusOK || textPage.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("zone text detail: status = %d, content-type = %q", textPage.Code, textPage.Header().Get("Content-Type"))
	}
	if strings.Contains(textPage.Body.String(), "<html") || !strings.Contains(textPage.Body.String(), "_verify.web.example.test.") {
		t.Fatalf("zone text detail = %s, want converted page text", textPage.Body.String())
	}
}
