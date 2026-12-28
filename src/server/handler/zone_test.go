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

	zoneList := ts.do(t, http.MethodGet, ts.base+"/orgs/dnsowner/zones?page=1&limit=1", nil, cookie)
	if zoneList.Code != http.StatusOK || !strings.Contains(zoneList.Body.String(), `"pagination": {`) ||
		!strings.Contains(zoneList.Body.String(), `"total": 1`) || !strings.Contains(zoneList.Body.String(), `"pages": 1`) {
		t.Fatalf("list zones pagination status/body = %d/%s", zoneList.Code, zoneList.Body.String())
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
	recordList := ts.do(t, http.MethodGet,
		fmt.Sprintf("%s/orgs/dnsowner/zones/%d/records?page=1&limit=1", ts.base, created.Data.Zone.ID), nil, cookie)
	if recordList.Code != http.StatusOK || !strings.Contains(recordList.Body.String(), `"pagination": {`) ||
		!strings.Contains(recordList.Body.String(), `"total": 1`) || !strings.Contains(recordList.Body.String(), `"pages": 1`) {
		t.Fatalf("list zone records pagination status/body = %d/%s", recordList.Code, recordList.Body.String())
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

func TestSecondaryZoneAPIStoresPrimaryEndpoints(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "dnssecondary")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/dnssecondary/zones",
		strings.NewReader(`{"name":"secondary.example.test","kind":"secondary","primaries":["192.0.2.53"]}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("create secondary zone: status = %d (%s)", response.Code, response.Body.String())
	}
	var created struct {
		Data struct {
			Zone struct {
				ID        int64    `json:"id"`
				Kind      string   `json:"kind"`
				Primaries []string `json:"primaries"`
			} `json:"zone"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode secondary zone: %v (%s)", err, response.Body.String())
	}
	if created.Data.Zone.ID < 1 || created.Data.Zone.Kind != "secondary" || len(created.Data.Zone.Primaries) != 1 || created.Data.Zone.Primaries[0] != "192.0.2.53:53" {
		t.Fatalf("created secondary zone = %+v", created.Data.Zone)
	}
	update := httptest.NewRequest(http.MethodPatch,
		fmt.Sprintf("%s/orgs/dnssecondary/zones/%d", ts.base, created.Data.Zone.ID), strings.NewReader(`{"view":"internal"}`))
	update.Header.Set("Content-Type", "application/json")
	update.AddCookie(cookie)
	updated := httptest.NewRecorder()
	ts.mux.ServeHTTP(updated, update)
	if updated.Code != http.StatusOK {
		t.Fatalf("update secondary zone: status = %d (%s)", updated.Code, updated.Body.String())
	}
	var result struct {
		Data struct {
			Primaries []string `json:"primaries"`
		} `json:"data"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode updated secondary zone: %v (%s)", err, updated.Body.String())
	}
	if len(result.Data.Primaries) != 1 || result.Data.Primaries[0] != "192.0.2.53:53" {
		t.Fatalf("updated secondary zone primaries = %#v", result.Data.Primaries)
	}
}

func TestZoneImportCreatesSecondaryWithoutImportingStaleMasterFile(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "secondaryimport")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/secondaryimport/zones/import",
		strings.NewReader(`{"name":"secondary.example.test","kind":"secondary","primaries":["192.0.2.53"]}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("import secondary zone: status = %d (%s)", response.Code, response.Body.String())
	}
	var imported struct {
		Data struct {
			Zone struct {
				Kind      string   `json:"kind"`
				Primaries []string `json:"primaries"`
				Status    string   `json:"status"`
			} `json:"zone"`
			RecordCount int `json:"record_count"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &imported); err != nil {
		t.Fatalf("decode imported secondary zone: %v (%s)", err, response.Body.String())
	}
	if imported.Data.Zone.Kind != "secondary" || imported.Data.Zone.Status != "pending" ||
		len(imported.Data.Zone.Primaries) != 1 || imported.Data.Zone.Primaries[0] != "192.0.2.53:53" || imported.Data.RecordCount != 0 {
		t.Fatalf("imported secondary zone = %+v, record count %d", imported.Data.Zone, imported.Data.RecordCount)
	}
	unsafe := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/secondaryimport/zones/import",
		strings.NewReader(`{"name":"stale.example.test","kind":"secondary","primaries":["192.0.2.53"],"master_file":"stale zone data"}`))
	unsafe.Header.Set("Content-Type", "application/json")
	unsafe.AddCookie(cookie)
	rejected := httptest.NewRecorder()
	ts.mux.ServeHTTP(rejected, unsafe)
	if rejected.Code != http.StatusUnprocessableEntity {
		t.Fatalf("secondary import with stale master-file data = %d (%s), want 422", rejected.Code, rejected.Body.String())
	}
}

func TestZoneAPIStoresAdditionalNotifyTargets(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "dnsnotifytarget")
	request := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/dnsnotifytarget/zones",
		strings.NewReader(`{"name":"notify.example.test","also_notify":["192.168.4.10","[2001:db8::10]:5300"]}`))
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
				AlsoNotify []string `json:"also_notify"`
			} `json:"zone"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode zone: %v (%s)", err, response.Body.String())
	}
	want := []string{"192.168.4.10:53", "[2001:db8::10]:5300"}
	if len(created.Data.Zone.AlsoNotify) != len(want) {
		t.Fatalf("also_notify = %#v, want %#v", created.Data.Zone.AlsoNotify, want)
	}
	for index := range want {
		if created.Data.Zone.AlsoNotify[index] != want[index] {
			t.Fatalf("also_notify = %#v, want %#v", created.Data.Zone.AlsoNotify, want)
		}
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
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid import: status = %d, want %d (%s)", response.Code, http.StatusUnprocessableEntity, response.Body.String())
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

func TestZoneDNSSECPageDisplaysAndExportsKSKCSKDSRecords(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "dnssecui")
	createRequest := httptest.NewRequest(http.MethodPost, ts.base+"/orgs/dnssecui/zones",
		strings.NewReader(`{"name":"ds.example.test"}`))
	createRequest.Header.Set("Content-Type", "application/json")
	createRequest.AddCookie(cookie)
	created := httptest.NewRecorder()
	ts.mux.ServeHTTP(created, createRequest)
	if created.Code != http.StatusOK {
		t.Fatalf("create zone: status = %d: %s", created.Code, created.Body.String())
	}
	var createResult struct {
		Data struct {
			Zone struct {
				ID int64 `json:"id"`
			} `json:"zone"`
			Verification struct {
				Value string `json:"value"`
			} `json:"verification"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createResult); err != nil {
		t.Fatalf("decode zone response: %v", err)
	}
	ts.svc.SetResolver(fixedTXTResolver{"_verify.ds.example.test.": {createResult.Data.Verification.Value}})
	verifyRequest := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/orgs/dnssecui/zones/%d/verification", ts.base, createResult.Data.Zone.ID), nil)
	verifyRequest.AddCookie(cookie)
	verified := httptest.NewRecorder()
	ts.mux.ServeHTTP(verified, verifyRequest)
	if verified.Code != http.StatusOK {
		t.Fatalf("verify zone: status = %d: %s", verified.Code, verified.Body.String())
	}

	zskRequest := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("%s/orgs/dnssecui/zones/%d/dnssec/keys", ts.base, createResult.Data.Zone.ID),
		strings.NewReader(`{"role":"zsk","algorithm":15}`))
	zskRequest.Header.Set("Content-Type", "application/json")
	zskRequest.AddCookie(cookie)
	zskCreated := httptest.NewRecorder()
	ts.mux.ServeHTTP(zskCreated, zskRequest)
	if zskCreated.Code != http.StatusOK {
		t.Fatalf("create ZSK: status = %d: %s", zskCreated.Code, zskCreated.Body.String())
	}
	var zskResult struct {
		Data struct {
			KeyTag uint16 `json:"key_tag"`
		} `json:"data"`
	}
	if err := json.Unmarshal(zskCreated.Body.Bytes(), &zskResult); err != nil {
		t.Fatalf("decode ZSK response: %v", err)
	}

	zonePath := fmt.Sprintf("/orgs/dnssecui/zones/%d", createResult.Data.Zone.ID)
	pageRequest := httptest.NewRequest(http.MethodGet, zonePath, nil)
	pageRequest.Header.Set("Accept", "text/html")
	pageRequest.AddCookie(cookie)
	page := httptest.NewRecorder()
	ts.mux.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "DNSSEC delegation") ||
		!strings.Contains(page.Body.String(), "Download DS records") {
		t.Fatalf("zone DNSSEC section: status = %d: %s", page.Code, page.Body.String())
	}

	exportPath := zonePath + "/dnssec/export"
	exportRequest := httptest.NewRequest(http.MethodGet, exportPath, nil)
	exportRequest.AddCookie(cookie)
	export := httptest.NewRecorder()
	ts.mux.ServeHTTP(export, exportRequest)
	if export.Code != http.StatusOK || export.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
		export.Header().Get("Content-Disposition") != `attachment; filename="dnssec-ds.txt"` {
		t.Fatalf("DS export: status = %d, headers = %v, body = %s", export.Code, export.Header(), export.Body.String())
	}
	lines := strings.Split(strings.TrimSpace(export.Body.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("DS export has %d records, want only the default CSK DS: %q", len(lines), export.Body.String())
	}
	fields := strings.Fields(lines[0])
	if len(fields) < 7 || fields[3] != "DS" || fields[4] == fmt.Sprint(zskResult.Data.KeyTag) {
		t.Fatalf("DS export record = %q, want a KSK/CSK DS and no ZSK DS", lines[0])
	}

	unauthenticated := httptest.NewRecorder()
	ts.mux.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, exportPath, nil))
	if unauthenticated.Code == http.StatusOK || strings.Contains(unauthenticated.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("unauthenticated DS export returned status %d and headers %v", unauthenticated.Code, unauthenticated.Header())
	}
}
