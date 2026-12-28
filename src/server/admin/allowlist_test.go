package admin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestAllowlistAdminAPICreatesChecksListsAndDeletesEntries(t *testing.T) {
	h, svc, _ := newTestHandler(t, nil)
	h.securityDB = svc.serverDB
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	h.config.Server.Token = token
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/allowlist"
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, base+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	created := request(http.MethodPost, "", `{"cidr":"203.0.113.9","description":"CI runner"}`)
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"cidr": "203.0.113.9/32"`) || !strings.Contains(created.Body.String(), `"added_by": "operator"`) {
		t.Fatalf("POST allowlist entry = %d: %s", created.Code, created.Body.String())
	}
	if !h.allowlistLookup.Contains("203.0.113.9") {
		t.Fatal("new entry did not take effect in the live matcher")
	}
	duplicate := request(http.MethodPost, "", `{"cidr":"203.0.113.9/32"}`)
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("POST duplicate = %d: %s", duplicate.Code, duplicate.Body.String())
	}
	check := request(http.MethodGet, "/check/203.0.113.9", "")
	if check.Code != http.StatusOK || !strings.Contains(check.Body.String(), `"allowlisted": true`) || !strings.Contains(check.Body.String(), `"description": "CI runner"`) {
		t.Fatalf("GET allowlist check = %d: %s", check.Code, check.Body.String())
	}
	var result struct {
		Data struct {
			Entries []struct {
				ID string `json:"id"`
			} `json:"entries"`
		} `json:"data"`
	}
	listed := request(http.MethodGet, "", "")
	if err := json.Unmarshal(listed.Body.Bytes(), &result); err != nil || listed.Code != http.StatusOK || len(result.Data.Entries) != 1 {
		t.Fatalf("GET allowlist = %d entries=%+v err=%v: %s", listed.Code, result.Data.Entries, err, listed.Body.String())
	}
	wantID := base64.RawURLEncoding.EncodeToString([]byte("203.0.113.9/32"))
	if result.Data.Entries[0].ID != wantID {
		t.Fatalf("entry ID = %q, want %q", result.Data.Entries[0].ID, wantID)
	}
	removed := request(http.MethodDelete, "/"+result.Data.Entries[0].ID, "")
	if removed.Code != http.StatusOK || h.allowlistLookup.Contains("203.0.113.9") {
		t.Fatalf("DELETE allowlist = %d, still matched=%v: %s", removed.Code, h.allowlistLookup.Contains("203.0.113.9"), removed.Body.String())
	}
	invalid := request(http.MethodPost, "", `{"cidr":"0.0.0.0/0"}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST broad range = %d: %s", invalid.Code, invalid.Body.String())
	}
}

func TestAllowlistAPIIncludesYAMLProvenance(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	h.config.Server.Security.Allowlist = []config.AllowlistEntry{{
		CIDR: "198.51.100.8/32", Description: "(no description)", AddedBy: "config",
	}}
	if err := h.allowlistLookup.Load(h.config.Server.Security.Allowlist); err != nil {
		t.Fatalf("load configured allowlist: %v", err)
	}
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	h.config.Server.Token = token
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/allowlist"
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	api.ServeHTTP(response, req)
	for _, field := range []string{`"cidr": "198.51.100.8/32"`, `"description": "(no description)"`, `"added_by": "config"`, `"added_at":`} {
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), field) {
			t.Fatalf("GET allowlist missing %s: status=%d body=%s", field, response.Code, response.Body.String())
		}
	}
}

func TestAllowlistAdminPageProvidesTranslatedFormsAndUpdatesLiveMatcher(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.securityDB = svc.serverDB
	session := createAdmin(t, svc, setupToken)
	admin, err := svc.CurrentAdmin(context.Background(), session)
	if err != nil {
		t.Fatalf("CurrentAdmin: %v", err)
	}
	if err := svc.SavePreferences(context.Background(), admin.ID, Preferences{Theme: "auto", FontSize: "medium", DateFormat: "YYYY-MM-DD", TimeFormat: "24h"}); err != nil {
		t.Fatalf("SavePreferences: %v", err)
	}
	h.config.Server.Security.Allowlist = []config.AllowlistEntry{{CIDR: "192.0.2.0/24", Description: "Office", AddedBy: "config"}}
	if err := h.allowlistLookup.Load(h.config.Server.Security.Allowlist); err != nil {
		t.Fatalf("load initial allowlist: %v", err)
	}
	base := h.config.AdminBasePath() + "/security/allowlist"
	web := h.Web()
	pageRequest := httptest.NewRequest(http.MethodGet, base, nil)
	pageRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	pageResponse := httptest.NewRecorder()
	web.ServeHTTP(pageResponse, pageRequest)
	for _, want := range []string{"Allowlist", "Authentication is always required", "192.0.2.0/24"} {
		if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), want) {
			t.Fatalf("allowlist page missing %q: status=%d body=%s", want, pageResponse.Code, pageResponse.Body.String())
		}
	}
	csrf := "allowlist-page-csrf"
	form := "csrf_token=" + csrf + "&cidr=198.51.100.27&description=monitor"
	add := httptest.NewRequest(http.MethodPost, base+"/add", strings.NewReader(form))
	add.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	add.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	add.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	added := httptest.NewRecorder()
	web.ServeHTTP(added, add)
	if added.Code != http.StatusSeeOther || !h.allowlistLookup.Contains("198.51.100.27") {
		t.Fatalf("POST allowlist page entry = %d, matched=%v: %s", added.Code, h.allowlistLookup.Contains("198.51.100.27"), added.Body.String())
	}
	addedAt := "2026-01-05T19:04:07Z"
	if _, err := svc.serverDB.Exec(`UPDATE allowlist_entries SET added_at = ? WHERE cidr = ?`, addedAt, "198.51.100.27/32"); err != nil {
		t.Fatalf("set allowlist timestamp: %v", err)
	}
	localized := httptest.NewRequest(http.MethodGet, base, nil)
	localized.Header.Set("Accept-Language", "de")
	localized.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	localizedResponse := httptest.NewRecorder()
	web.ServeHTTP(localizedResponse, localized)
	for _, want := range []string{`datetime="2026-01-05T19:04:07Z"`, "2026-01-05 14:04"} {
		if localizedResponse.Code != http.StatusOK || !strings.Contains(localizedResponse.Body.String(), want) {
			t.Fatalf("localized allowlist page missing %q: status=%d body=%s", want, localizedResponse.Code, localizedResponse.Body.String())
		}
	}
	if err := svc.SavePreferences(context.Background(), admin.ID, Preferences{Theme: "auto", FontSize: "medium", DateFormat: "auto", TimeFormat: "auto"}); err != nil {
		t.Fatalf("reset display preferences: %v", err)
	}
	automatic := httptest.NewRequest(http.MethodGet, base, nil)
	automatic.Header.Set("Accept-Language", "de")
	automatic.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	automaticResponse := httptest.NewRecorder()
	web.ServeHTTP(automaticResponse, automatic)
	if automaticResponse.Code != http.StatusOK || !strings.Contains(automaticResponse.Body.String(), "05.01.2026 14:04:07 EST") {
		t.Fatalf("German locale datetime layout = %d: %s", automaticResponse.Code, automaticResponse.Body.String())
	}
	check := httptest.NewRequest(http.MethodGet, base+"?ip=198.51.100.27", nil)
	check.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	checked := httptest.NewRecorder()
	web.ServeHTTP(checked, check)
	if checked.Code != http.StatusOK || !strings.Contains(checked.Body.String(), "This address is allowlisted") {
		t.Fatalf("GET allowlist check page = %d: %s", checked.Code, checked.Body.String())
	}
}
