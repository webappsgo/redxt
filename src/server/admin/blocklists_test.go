package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/blocklist"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

func TestBlocklistAdminAPICreatesAndRemovesSources(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	h.config.Server.Token = token
	requests := 0
	feed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		_, _ = w.Write([]byte("203.0.113.8\n"))
	}))
	defer feed.Close()
	dataDir := t.TempDir()
	blocklistDir := filepath.Join(dataDir, "security", "blocklists")
	if err := os.MkdirAll(blocklistDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(blocklistDir, "operator_feed.txt"), []byte("203.0.113.8\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	manager, err := blocklist.NewManager(dataDir, feed.Client(), nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	h.blocklists = manager
	h.reloadBlocklists = func() {
		if h.config.Server.Security.Blocklists.Enabled {
			manager.Load(h.blocklistSources())
		} else {
			manager.Clear()
		}
	}
	h.retireBlocklistSource = manager.RetireSource
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/network/blocklists"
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

	created := request(http.MethodPost, "/sources", `{"name":"operator_feed","type":"ip","url":"`+feed.URL+`"}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("POST source status=%d body=%s", created.Code, created.Body.String())
	}
	if len(h.config.Server.Security.Blocklists.ExtraSources) != 1 || h.config.Server.Security.Blocklists.ExtraSources[0].Format != blocklist.FormatAuto {
		t.Fatalf("source config = %+v", h.config.Server.Security.Blocklists.ExtraSources)
	}
	if requests != 0 {
		t.Fatalf("source POST unexpectedly fetched the feed: requests=%d", requests)
	}
	if got := request(http.MethodDelete, "/sources/"+blocklist.BuiltinID, ""); got.Code != http.StatusForbidden {
		t.Fatalf("DELETE built-in status=%d body=%s", got.Code, got.Body.String())
	}
	removed := request(http.MethodDelete, "/sources/operator_feed", "")
	if removed.Code != http.StatusNoContent {
		t.Fatalf("DELETE source status=%d body=%s", removed.Code, removed.Body.String())
	}
	if len(h.config.Server.Security.Blocklists.ExtraSources) != 0 {
		t.Fatalf("source configuration remains after delete: %+v", h.config.Server.Security.Blocklists.ExtraSources)
	}
	if current := manager.Current(); current == nil || !current.MatchIP("203.0.113.8") {
		t.Fatal("last-good source stopped matching after removal")
	}
}

func TestBlocklistAdminAPISettingsStatsAndValidation(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	h.config.Server.Token = token
	dataDir := t.TempDir()
	blocklistDir := filepath.Join(dataDir, "security", "blocklists")
	if err := os.MkdirAll(blocklistDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(blocklistDir, blocklist.BuiltinID+".txt"), []byte("203.0.113.0/24\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	manager, err := blocklist.NewManager(dataDir, http.DefaultClient, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	h.blocklists = manager
	h.reloadBlocklists = func() {
		if h.config.Server.Security.Blocklists.Enabled {
			manager.Load(h.blocklistSources())
		} else {
			manager.Clear()
		}
	}
	manager.RecordBlocked()
	manager.Load([]blocklist.Source{blocklist.BuiltinSource()})
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/network/blocklists"
	get := httptest.NewRequest(http.MethodGet, base, nil)
	get.Header.Set("Authorization", "Bearer "+token)
	got := httptest.NewRecorder()
	api.ServeHTTP(got, get)
	var summary struct {
		Data struct {
			BlockedToday uint64 `json:"blocked_today"`
		} `json:"data"`
	}
	if err := json.Unmarshal(got.Body.Bytes(), &summary); err != nil {
		t.Fatalf("decode GET summary: %v", err)
	}
	if got.Code != http.StatusOK || summary.Data.BlockedToday != 1 {
		t.Fatalf("GET summary status=%d body=%s", got.Code, got.Body.String())
	}
	check := httptest.NewRequest(http.MethodGet, base+"/check/203.0.113.7", nil)
	check.Header.Set("Authorization", "Bearer "+token)
	checked := httptest.NewRecorder()
	api.ServeHTTP(checked, check)
	var match struct {
		Data struct {
			Blocked      bool   `json:"blocked"`
			MatchedRange string `json:"matched_range"`
		} `json:"data"`
	}
	if err := json.Unmarshal(checked.Body.Bytes(), &match); err != nil {
		t.Fatalf("decode IP check: %v", err)
	}
	if checked.Code != http.StatusOK || !match.Data.Blocked || match.Data.MatchedRange != "203.0.113.0/24" {
		t.Fatalf("GET IP check status=%d body=%s", checked.Code, checked.Body.String())
	}
	patch := httptest.NewRequest(http.MethodPatch, base, strings.NewReader(`{"action":"drop","enabled":false}`))
	patch.Header.Set("Authorization", "Bearer "+token)
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	api.ServeHTTP(updated, patch)
	if updated.Code != http.StatusOK || h.config.Server.Security.Blocklists.Enabled || h.config.Server.Security.Blocklists.Action != "drop" {
		t.Fatalf("PATCH settings status=%d config=%+v body=%s", updated.Code, h.config.Server.Security.Blocklists, updated.Body.String())
	}
	if current := manager.Current(); current == nil || current.MatchIP("203.0.113.7") {
		t.Fatal("disabling the feature retained active rules")
	}
	unknown := httptest.NewRequest(http.MethodPatch, base, strings.NewReader(`{"unexpected":true}`))
	unknown.Header.Set("Authorization", "Bearer "+token)
	unknown.Header.Set("Content-Type", "application/json")
	bad := httptest.NewRecorder()
	api.ServeHTTP(bad, unknown)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d body=%s", bad.Code, bad.Body.String())
	}
	var envelope map[string]any
	if err := json.Unmarshal(got.Body.Bytes(), &envelope); err != nil || envelope["ok"] != true {
		t.Fatalf("GET response envelope=%v err=%v", envelope, err)
	}
}

func TestValidBlocklistSourceID(t *testing.T) {
	for value, want := range map[string]bool{
		"alpha": true, "1-list": true, "firehol_level1": false,
		"Upper": false, "bad/name": false, "": false,
		strings.Repeat("a", 65): false,
	} {
		if got := validBlocklistSourceID(value); got != want {
			t.Errorf("validBlocklistSourceID(%q) = %v, want %v", value, got, want)
		}
	}
	if !validBlocklistSettings(config.SecurityBlocklists{Action: "reject", ExtraSources: []config.SecurityBlocklistSource{}}) {
		t.Fatal("valid default blocklist settings rejected")
	}
}

func TestBlocklistAdminPageAndNoJavaScriptForms(t *testing.T) {
	h, service, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, service, setupToken)
	requests := 0
	feed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		_, _ = w.Write([]byte("203.0.113.9\n"))
	}))
	defer feed.Close()
	manager, err := blocklist.NewManager(t.TempDir(), feed.Client(), nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	h.blocklists = manager
	h.reloadBlocklists = func() {
		if h.config.Server.Security.Blocklists.Enabled {
			manager.Load(h.blocklistSources())
		} else {
			manager.Clear()
		}
	}
	page := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/network/blocklists", nil)
	page.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	pageResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(pageResponse, page)
	for _, expected := range []string{
		"Blocklists", "network/blocklists/settings", "network/blocklists/sources",
		"network/blocklists/update", "network/blocklists/check", `name="csrf_token"`,
	} {
		if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), expected) {
			t.Fatalf("GET blocklist page is missing %q: status=%d body=%s", expected, pageResponse.Code, pageResponse.Body.String())
		}
	}
	form := url.Values{"name": {"web_feed"}, "type": {blocklist.TypeIP}, "url": {feed.URL}}
	add := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/network/blocklists/sources", strings.NewReader(form.Encode()))
	add.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	add.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	added := httptest.NewRecorder()
	h.Web().ServeHTTP(added, add)
	if added.Code != http.StatusSeeOther || len(h.config.Server.Security.Blocklists.ExtraSources) != 1 {
		t.Fatalf("POST add source status=%d config=%+v body=%s", added.Code, h.config.Server.Security.Blocklists.ExtraSources, added.Body.String())
	}
	if enabled := h.config.Server.Security.Blocklists.ExtraSources[0].Enabled; enabled == nil || !*enabled {
		t.Fatalf("new source enabled = %v, want default true", enabled)
	}
	if requests != 0 {
		t.Fatalf("adding source fetched its feed %d times", requests)
	}
	settings := url.Values{"action": {"drop"}}
	save := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/network/blocklists/settings", strings.NewReader(settings.Encode()))
	save.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	save.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	saved := httptest.NewRecorder()
	h.Web().ServeHTTP(saved, save)
	if saved.Code != http.StatusSeeOther || h.config.Server.Security.Blocklists.Enabled || h.config.Server.Security.Blocklists.Action != "drop" {
		t.Fatalf("POST settings status=%d settings=%+v body=%s", saved.Code, h.config.Server.Security.Blocklists, saved.Body.String())
	}
}
