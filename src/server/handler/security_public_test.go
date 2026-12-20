package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/template"
)

func TestSecurityTextAndJSONUseSameContacts(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Contact.Security.Email = "security@example.test"
	pages, err := template.New()
	if err != nil {
		t.Fatalf("template.New: %v", err)
	}
	h := NewPublicSecurityHandler(cfg, pages, func(_ context.Context, supplied string, _ time.Time) (string, int64, bool, error) {
		if supplied != "" {
			return "fedcba9876543210", 8, true, nil
		}
		return "0123456789abcdef", 8, true, nil
	}, func(context.Context) ([]SecurityThanksEntry, error) {
		return []SecurityThanksEntry{}, nil
	}, func(*http.Request) (string, string) { return "https", "https://example.test" })

	text := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(text, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if text.Code != http.StatusOK || text.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("security.txt response = %d, %q", text.Code, text.Header().Get("Content-Type"))
	}
	for _, want := range []string{
		"Contact: " + cfg.Web.Security.ReportURL,
		"Contact: https://example.test/server/contact?security_id=0123456789abcdef",
		"Contact: mailto:security@example.test",
		"Policy: https://example.test/server/security/policy",
		"Expires: ",
	} {
		if !strings.Contains(text.Body.String(), want) {
			t.Errorf("security.txt missing %q: %s", want, text.Body.String())
		}
	}

	api := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, cfg.APIBasePath()+"/server/security", nil)
	apiRequest.Header.Set("Accept", "application/json")
	h.SecurityAPI().ServeHTTP(api, apiRequest)
	if api.Code != http.StatusOK {
		t.Fatalf("security API status = %d: %s", api.Code, api.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			Contacts []securityContact `json:"contacts"`
			PGP      publicPGP         `json:"pgp"`
		} `json:"data"`
	}
	if err := json.Unmarshal(api.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode security API: %v", err)
	}
	if !response.OK || len(response.Data.Contacts) != 3 || response.Data.Contacts[1].Value != "https://example.test/server/contact?security_id=0123456789abcdef" {
		t.Fatalf("unexpected security API contacts: %+v", response.Data.Contacts)
	}
	if response.Data.PGP.Available || response.Data.PGP.URL != nil || response.Data.PGP.Fingerprint != nil {
		t.Fatalf("unexpected absent PGP metadata: %+v", response.Data.PGP)
	}
}

func TestSecurityThanksAPIUsesISODateAndPageLocalizesDate(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	ts := newTestServer(t)
	h := ts.handler
	h.securityThanks = func(context.Context) ([]SecurityThanksEntry, error) {
		return []SecurityThanksEntry{{Credit: "Researcher", Date: time.Date(2026, time.January, 1, 2, 0, 0, 0, time.UTC), Severity: "high"}}, nil
	}

	page := httptest.NewRecorder()
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/security/thanks?lang=ar", nil)
	h.SecurityWeb().ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "٣١/١٢/٢٠٢٥") {
		t.Fatalf("localized security thanks page = %d: %s", page.Code, page.Body.String())
	}

	api := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, h.config.APIBasePath()+"/server/security/thanks", nil)
	h.SecurityAPI().ServeHTTP(api, apiRequest)
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), `"date": "2026-01-01"`) {
		t.Fatalf("ISO security thanks API = %d: %s", api.Code, api.Body.String())
	}
}

func TestSecurityContactFormIsOmittedWhenDisabled(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Pages.Contact.Enabled = false
	pages, err := template.New()
	if err != nil {
		t.Fatalf("template.New: %v", err)
	}
	h := NewPublicSecurityHandler(cfg, pages, func(context.Context, string, time.Time) (string, int64, bool, error) {
		return "0123456789abcdef", 8, true, nil
	}, nil, func(*http.Request) (string, string) { return "https", "https://example.test" })
	response := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if strings.Contains(response.Body.String(), "/server/contact?security_id=") {
		t.Fatalf("disabled contact form was advertised: %s", response.Body.String())
	}
}

func TestSecurityReportHeadDoesNotConsumeStatusToken(t *testing.T) {
	ts := newTestServer(t)
	h := ts.handler
	var consumeValues []bool
	h.SetContactProviders(nil, func(_ context.Context, _, token string, consume bool) (SecurityStatus, error) {
		consumeValues = append(consumeValues, consume)
		if token == "invalid" {
			return SecurityStatus{}, errors.New("invalid status token")
		}
		return SecurityStatus{Status: "triaged"}, nil
	}, nil, nil, nil, nil, nil, nil, nil)
	path := "/server/security/report/sec_0123456789abcdef?token=secret"
	head := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(head, httptest.NewRequest(http.MethodHead, path, nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD response = %d with %d body bytes", head.Code, head.Body.Len())
	}
	invalidHead := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(invalidHead, httptest.NewRequest(http.MethodHead, "/server/security/report/sec_0123456789abcdef?token=invalid", nil))
	if invalidHead.Code != http.StatusNotFound || invalidHead.Body.Len() != 0 {
		t.Fatalf("invalid-token HEAD response = %d with %d body bytes", invalidHead.Code, invalidHead.Body.Len())
	}
	get := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(get, httptest.NewRequest(http.MethodGet, path, nil))
	if get.Code != http.StatusOK {
		t.Fatalf("GET response = %d: %s", get.Code, get.Body.String())
	}
	if len(consumeValues) != 3 || consumeValues[0] || consumeValues[1] || !consumeValues[2] {
		t.Fatalf("status token consume flags = %v, want [false false true]", consumeValues)
	}
}
