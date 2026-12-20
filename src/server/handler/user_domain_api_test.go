package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDomainListPageBoundsAndValidatesInput(t *testing.T) {
	tests := []struct {
		name    string
		query   string
		page    int
		perPage int
		valid   bool
	}{
		{name: "defaults", valid: true, page: 1, perPage: 25},
		{name: "requested", query: "?page=3&per_page=40", valid: true, page: 3, perPage: 40},
		{name: "bounded", query: "?per_page=500", valid: true, page: 1, perPage: 100},
		{name: "zero page", query: "?page=0", valid: false},
		{name: "duplicate", query: "?page=1&page=2", valid: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/users/domains"+tt.query, nil)
			page, perPage, valid := domainListPage(r)
			if valid != tt.valid || (valid && (page != tt.page || perPage != tt.perPage)) {
				t.Fatalf("domainListPage = (%d, %d, %v), want (%d, %d, %v)", page, perPage, valid, tt.page, tt.perPage, tt.valid)
			}
		})
	}
}

func doUserDomainJSON(t *testing.T, ts *testServer, cookie *http.Cookie, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	ts.mux.ServeHTTP(rec, req)
	return rec
}

func TestUserDomainAPIScopesClaimsToAuthenticatedOwner(t *testing.T) {
	ts := newTestServer(t)
	owner := ts.account(t, "domainowner")
	other := ts.account(t, "domainother")
	var authenticatedUserID int64
	if err := ts.db.QueryRow(`SELECT id FROM users WHERE username = ?`, "domainowner").Scan(&authenticatedUserID); err != nil {
		t.Fatal(err)
	}
	var personalOrgCount int
	if err := ts.db.QueryRow(`SELECT COUNT(*) FROM organizations WHERE owner_id = ? AND personal = 1`, authenticatedUserID).Scan(&personalOrgCount); err != nil {
		t.Fatal(err)
	}
	if personalOrgCount != 1 {
		t.Fatalf("registered user has %d personal organizations, want 1", personalOrgCount)
	}
	path := ts.base + "/users/domains"

	created := doUserDomainJSON(t, ts, owner, http.MethodPost, path, `{"domain":"api.example.test"}`)
	if created.Code != http.StatusOK {
		t.Fatalf("create user domain = %d: %s", created.Code, created.Body.String())
	}
	var createEnvelope struct {
		Data struct {
			ID                 int64  `json:"id"`
			Domain             string `json:"domain"`
			Status             string `json:"status"`
			VerificationStatus string `json:"verification_status"`
			VerificationToken  string `json:"verification_token"`
			DNSInstructions    struct {
				Verification domainDNSRecord `json:"verification"`
			} `json:"dns_instructions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createEnvelope); err != nil {
		t.Fatal(err)
	}
	data := createEnvelope.Data
	if data.ID == 0 || data.Domain != "api.example.test" || data.Status != "pending" ||
		data.VerificationStatus != "pending" || data.VerificationToken == "" ||
		data.DNSInstructions.Verification.Value != data.VerificationToken ||
		data.DNSInstructions.Verification.Name != "_verify.api.example.test" {
		t.Fatalf("user domain claim response = %+v", data)
	}
	var ownerType string
	var ownerID int64
	if err := ts.db.QueryRow(`SELECT owner_type, owner_id FROM custom_domains WHERE id = ?`, data.ID).Scan(&ownerType, &ownerID); err != nil {
		t.Fatal(err)
	}
	if ownerType != "user" {
		t.Fatalf("domain owner type = %q, want user", ownerType)
	}
	var storedOwner int64
	if err := ts.db.QueryRow(`SELECT owner_id FROM custom_domains WHERE id = ?`, data.ID).Scan(&storedOwner); err != nil {
		t.Fatal(err)
	}
	if storedOwner != authenticatedUserID {
		t.Fatalf("domain owner id = %d, want authenticated user %d", storedOwner, authenticatedUserID)
	}

	domainPath := path + "/api.example.test"
	read := doUserDomainJSON(t, ts, owner, http.MethodGet, domainPath, "")
	if read.Code != http.StatusOK {
		t.Fatalf("read own domain = %d: %s", read.Code, read.Body.String())
	}
	foreign := doUserDomainJSON(t, ts, other, http.MethodGet, domainPath, "")
	if foreign.Code != http.StatusNotFound {
		t.Fatalf("read another user's domain = %d, want 404: %s", foreign.Code, foreign.Body.String())
	}
	ssl := doUserDomainJSON(t, ts, owner, http.MethodGet, domainPath+"/ssl", "")
	var sslEnvelope struct {
		Data struct {
			Domain       string `json:"domain"`
			SSLStatus    string `json:"ssl_status"`
			SSLEnabled   bool   `json:"ssl_enabled"`
			SSLChallenge string `json:"ssl_challenge"`
		} `json:"data"`
	}
	if err := json.Unmarshal(ssl.Body.Bytes(), &sslEnvelope); err != nil {
		t.Fatal(err)
	}
	if ssl.Code != http.StatusOK || sslEnvelope.Data.Domain != "api.example.test" || sslEnvelope.Data.SSLStatus != "none" || !sslEnvelope.Data.SSLEnabled {
		t.Fatalf("read SSL status = %d %+v: %s", ssl.Code, sslEnvelope.Data, ssl.Body.String())
	}
	dns := doUserDomainJSON(t, ts, owner, http.MethodGet, domainPath+"/dns", "")
	if dns.Code != http.StatusOK || !strings.Contains(dns.Body.String(), "_verify.api.example.test") {
		t.Fatalf("read DNS instructions = %d: %s", dns.Code, dns.Body.String())
	}
	removed := doUserDomainJSON(t, ts, owner, http.MethodDelete, domainPath, "")
	var removeEnvelope struct {
		Data struct {
			Removed bool `json:"removed"`
		} `json:"data"`
	}
	if err := json.Unmarshal(removed.Body.Bytes(), &removeEnvelope); err != nil {
		t.Fatal(err)
	}
	if removed.Code != http.StatusOK || !removeEnvelope.Data.Removed {
		t.Fatalf("remove own domain = %d: %s", removed.Code, removed.Body.String())
	}
}
