package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestZoneTemplateAPICRUDIsOrganizationScoped(t *testing.T) {
	ts := newTestServer(t)
	ownerCookie := ts.account(t, "templateowner")
	otherCookie := ts.account(t, "templateother")
	body := `{"name":"standard","description":"Default nameservers","variables":[{"name":"domain","default":"example.test"}],"records":[{"name":"@","type":"NS","ttl":3600,"rdata":"ns1.${domain}."}]}`
	createdResponse := doZoneTemplateJSON(ts, http.MethodPost, ts.base+"/orgs/templateowner/zone-templates", body, ownerCookie)
	if createdResponse.Code != http.StatusOK {
		t.Fatalf("create template status = %d: %s", createdResponse.Code, createdResponse.Body.String())
	}
	var created struct {
		Data struct {
			ID        int64  `json:"id"`
			Name      string `json:"name"`
			OrgID     int64  `json:"org_id"`
			Variables []struct {
				Name string `json:"name"`
			} `json:"variables"`
			Records []struct {
				RData string `json:"rdata"`
			} `json:"records"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createdResponse.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Data.ID < 1 || created.Data.Name != "standard" || created.Data.OrgID < 1 ||
		len(created.Data.Variables) != 1 || created.Data.Variables[0].Name != "domain" ||
		len(created.Data.Records) != 1 || created.Data.Records[0].RData != "ns1.${domain}." {
		t.Fatalf("created template = %+v", created.Data)
	}
	path := ts.base + "/orgs/templateowner/zone-templates/" + strconv.FormatInt(created.Data.ID, 10)
	otherOrgRead := ts.do(t, http.MethodGet, ts.base+"/orgs/templateother/zone-templates/"+strconv.FormatInt(created.Data.ID, 10), nil, otherCookie)
	if otherOrgRead.Code != http.StatusNotFound {
		t.Fatalf("cross-org template read status = %d, want 404: %s", otherOrgRead.Code, otherOrgRead.Body.String())
	}
	patchResponse := doZoneTemplateJSON(ts, http.MethodPatch, path, `{"description":"Changed"}`, ownerCookie)
	if patchResponse.Code != http.StatusOK || !strings.Contains(patchResponse.Body.String(), `"description": "Changed"`) {
		t.Fatalf("update template status = %d: %s", patchResponse.Code, patchResponse.Body.String())
	}
	listResponse := ts.do(t, http.MethodGet, ts.base+"/orgs/templateowner/zone-templates?page=1&limit=1", nil, ownerCookie)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), `"name": "standard"`) ||
		!strings.Contains(listResponse.Body.String(), `"page": 1`) || !strings.Contains(listResponse.Body.String(), `"limit": 1`) ||
		!strings.Contains(listResponse.Body.String(), `"total": 1`) || !strings.Contains(listResponse.Body.String(), `"pages": 1`) {
		t.Fatalf("list templates status = %d: %s", listResponse.Code, listResponse.Body.String())
	}
	otherAccount, _, err := ts.svc.ResolveSession(context.Background(), otherCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.svc.DeleteZoneTemplate(context.Background(), created.Data.OrgID, otherAccount.ID, created.Data.ID); err == nil {
		t.Fatal("service allowed a non-member actor to delete a template")
	}
	deleteResponse := ts.do(t, http.MethodDelete, path, nil, ownerCookie)
	if deleteResponse.Code != http.StatusOK || !strings.Contains(deleteResponse.Body.String(), `"deleted": true`) {
		t.Fatalf("delete template status = %d: %s", deleteResponse.Code, deleteResponse.Body.String())
	}
	missing := ts.do(t, http.MethodGet, path, nil, ownerCookie)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("read deleted template status = %d, want 404: %s", missing.Code, missing.Body.String())
	}
}

func TestZoneTemplateCanBeAppliedFromOrganizationPageWithoutJavaScript(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "templateui")
	createdResponse := doZoneTemplateJSON(ts, http.MethodPost, ts.base+"/orgs/templateui/zone-templates",
		`{"name":"nameservers","variables":[{"name":"domain","default":"default.test"}],"records":[{"name":"@","type":"NS","ttl":3600,"rdata":"ns1.${domain}."}]}`,
		cookie)
	if createdResponse.Code != http.StatusOK {
		t.Fatalf("create template status = %d: %s", createdResponse.Code, createdResponse.Body.String())
	}
	var template struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createdResponse.Body.Bytes(), &template); err != nil || template.Data.ID < 1 {
		t.Fatalf("decode created template: template=%+v err=%v", template, err)
	}

	page := ts.do(t, http.MethodGet, "/orgs/templateui", nil, cookie)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="template_id"`) ||
		!strings.Contains(page.Body.String(), `name="variables_json"`) || !strings.Contains(page.Body.String(), "${domain}") {
		t.Fatalf("organization page does not expose the no-JavaScript template controls: status=%d body=%s", page.Code, page.Body.String())
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([^\"]+)"`).FindStringSubmatch(page.Body.String())
	if len(csrf) != 2 {
		t.Fatalf("organization page has no CSRF field: %s", page.Body.String())
	}
	form := url.Values{
		"csrf_token":     {csrf[1]},
		"name":           {"templated-ui.test"},
		"kind":           {"primary"},
		"template_id":    {strconv.FormatInt(template.Data.ID, 10)},
		"variables_json": {`{"domain":"example.test"}`},
	}
	postCookies := append([]*http.Cookie{cookie}, page.Result().Cookies()...)
	createdZone := ts.do(t, http.MethodPost, "/orgs/templateui/zones", form, postCookies...)
	if createdZone.Code != http.StatusSeeOther {
		t.Fatalf("create templated zone status = %d: %s", createdZone.Code, createdZone.Body.String())
	}
	account, _, err := ts.svc.ResolveSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatalf("resolve account session: %v", err)
	}
	org, err := ts.svc.AccessBySlug(context.Background(), "templateui", account.ID)
	if err != nil {
		t.Fatalf("read personal organization access: %v", err)
	}
	zones, err := ts.svc.ListZones(context.Background(), org.Org.ID, account.ID)
	if err != nil {
		t.Fatalf("list zones: %v", err)
	}
	var zoneID int64
	for _, zone := range zones {
		if zone.Name == "templated-ui.test." {
			zoneID = zone.ID
		}
	}
	if zoneID == 0 {
		t.Fatalf("templated zone was not created: %+v", zones)
	}
	records, err := ts.svc.ListZoneRecords(context.Background(), org.Org.ID, account.ID, zoneID)
	if err != nil {
		t.Fatalf("list template-created records: %v", err)
	}
	if len(records) != 1 || records[0].RData != "ns1.example.test." {
		t.Fatalf("template-created records = %+v, want expanded record", records)
	}
}

func TestZoneTemplateCanBeAppliedByZoneCreateAPI(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "templateapi")
	createdResponse := doZoneTemplateJSON(ts, http.MethodPost, ts.base+"/orgs/templateapi/zone-templates",
		`{"name":"nameservers","variables":[{"name":"domain"}],"records":[{"name":"@","type":"NS","ttl":3600,"rdata":"ns1.${domain}."}]}`,
		cookie)
	if createdResponse.Code != http.StatusOK {
		t.Fatalf("create template status = %d: %s", createdResponse.Code, createdResponse.Body.String())
	}
	var template struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createdResponse.Body.Bytes(), &template); err != nil || template.Data.ID < 1 {
		t.Fatalf("decode created template: template=%+v err=%v", template, err)
	}

	zoneResponse := doZoneTemplateJSON(ts, http.MethodPost, ts.base+"/orgs/templateapi/zones",
		`{"name":"templated-api.test","template_id":`+strconv.FormatInt(template.Data.ID, 10)+`,"variables":{"domain":"example.test"}}`,
		cookie)
	if zoneResponse.Code != http.StatusOK {
		t.Fatalf("create templated zone status = %d: %s", zoneResponse.Code, zoneResponse.Body.String())
	}
	account, _, err := ts.svc.ResolveSession(context.Background(), cookie.Value)
	if err != nil {
		t.Fatalf("resolve account session: %v", err)
	}
	org, err := ts.svc.AccessBySlug(context.Background(), "templateapi", account.ID)
	if err != nil {
		t.Fatalf("read organization access: %v", err)
	}
	zones, err := ts.svc.ListZones(context.Background(), org.Org.ID, account.ID)
	if err != nil {
		t.Fatalf("list zones: %v", err)
	}
	var zoneID int64
	for _, zone := range zones {
		if zone.Name == "templated-api.test." {
			zoneID = zone.ID
		}
	}
	if zoneID == 0 {
		t.Fatalf("templated zone was not created: %+v", zones)
	}
	records, err := ts.svc.ListZoneRecords(context.Background(), org.Org.ID, account.ID, zoneID)
	if err != nil {
		t.Fatalf("list template-created records: %v", err)
	}
	if len(records) != 1 || records[0].RData != "ns1.example.test." {
		t.Fatalf("template-created records = %+v, want expanded record", records)
	}
}

func doZoneTemplateJSON(ts *testServer, method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	ts.mux.ServeHTTP(response, request)
	return response
}
