package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestUserConsentAPIAppendsValidatedHistoryAndImportsCookie(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "privacy-consent-api")
	updated := privacyJSONRequest(ts, http.MethodPatch, ts.base+"/users/consents", `{"consents":{"preferences":true,"analytics":false}}`, cookie)
	if updated.Code != http.StatusOK {
		t.Fatalf("PATCH consents = %d %s", updated.Code, updated.Body.String())
	}
	read := ts.do(t, http.MethodGet, ts.base+"/users/consents", nil, cookie)
	if read.Code != http.StatusOK || read.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET consents = %d %s", read.Code, read.Body.String())
	}
	var response struct {
		Data struct {
			Latest  map[string]bool `json:"latest"`
			History []struct {
				Category      string `json:"category"`
				Value         bool   `json:"value"`
				PolicyVersion string `json:"policy_version"`
				Source        string `json:"source"`
			} `json:"history"`
		} `json:"data"`
	}
	if err := json.Unmarshal(read.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode consent history: %v", err)
	}
	if response.Data.Latest["preferences"] != true || response.Data.Latest["analytics"] != false || len(response.Data.History) != 2 {
		t.Fatalf("consent result = %+v", response.Data)
	}
	for _, record := range response.Data.History {
		if record.PolicyVersion != "1" || record.Source != "account_update" {
			t.Errorf("client-controlled consent metadata in record: %+v", record)
		}
	}

	encoded := url.PathEscape(`{"essential":true,"preferences":false,"analytics":true,"timestamp":1700000000}`)
	body, err := json.Marshal(map[string]string{"cookie_consent": encoded})
	if err != nil {
		t.Fatalf("marshal cookie import: %v", err)
	}
	imported := privacyJSONRequest(ts, http.MethodPost, ts.base+"/users/consents/import", string(body), cookie)
	if imported.Code != http.StatusOK {
		t.Fatalf("POST consent import = %d %s", imported.Code, imported.Body.String())
	}
	read = ts.do(t, http.MethodGet, ts.base+"/users/consents", nil, cookie)
	if err := json.Unmarshal(read.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode imported consent history: %v", err)
	}
	if len(response.Data.History) != 4 || response.Data.Latest["preferences"] || !response.Data.Latest["analytics"] {
		t.Fatalf("import did not append both latest values: %+v", response.Data)
	}
	for _, record := range response.Data.History[2:] {
		if record.Source != "user_import" {
			t.Errorf("import source = %q, want user_import", record.Source)
		}
	}
	other := ts.account(t, "privacy-consent-other")
	otherHistory := ts.do(t, http.MethodGet, ts.base+"/users/consents", nil, other)
	if otherHistory.Code != http.StatusOK || strings.Contains(otherHistory.Body.String(), "privacy-consent-api@example.test") {
		t.Fatalf("consent history crossed accounts: %d %s", otherHistory.Code, otherHistory.Body.String())
	}
}

func TestUserConsentAPIRejectsEssentialUnknownAndMalformedValues(t *testing.T) {
	ts := newTestServer(t)
	cookie := ts.account(t, "privacy-consent-invalid")
	for _, body := range []string{
		`{"consents":{"essential":true}}`,
		`{"consents":{"marketing":true}}`,
		`{"consents":{"analytics":"true"}}`,
		`{"consents":{"analytics":null}}`,
		`{"consents":{"analytics":true},"user_id":1}`,
	} {
		response := privacyJSONRequest(ts, http.MethodPatch, ts.base+"/users/consents", body, cookie)
		if response.Code != http.StatusBadRequest {
			t.Errorf("PATCH consents %s = %d %s, want 400", body, response.Code, response.Body.String())
		}
	}
	for _, encoded := range []string{
		"%ZZ",
		url.PathEscape(`{"essential":false,"preferences":true,"analytics":false,"timestamp":1}`),
		url.PathEscape(`{"essential":true,"preferences":true,"timestamp":1}`),
		url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":"1"}`),
		url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1,"user_id":1}`),
	} {
		body, _ := json.Marshal(map[string]string{"cookie_consent": encoded})
		response := privacyJSONRequest(ts, http.MethodPost, ts.base+"/users/consents/import", string(body), cookie)
		if response.Code != http.StatusBadRequest {
			t.Errorf("import malformed cookie %q = %d %s, want 400", encoded, response.Code, response.Body.String())
		}
	}
}

func TestConsentHistoryStoreErrorsDoNotLeakOtherUser(t *testing.T) {
	ts := newTestServer(t)
	first := ts.account(t, "privacy-consent-first")
	second := ts.account(t, "privacy-consent-second")
	firstUser, _, err := ts.svc.ResolveSession(context.Background(), first.Value)
	if err != nil {
		t.Fatalf("ResolveSession: %v", err)
	}
	if err := ts.svc.SaveUserConsents(context.Background(), firstUser.ID, map[string]bool{"preferences": true}); err != nil {
		t.Fatalf("SaveUserConsents: %v", err)
	}
	response := ts.do(t, http.MethodGet, ts.base+"/users/consents", nil, second)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"preferences":true`) {
		t.Fatalf("other user's latest consent was visible: %d %s", response.Code, response.Body.String())
	}
}
