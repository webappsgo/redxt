package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/template"
)

func TestSecurityTextAndJSONUseSameContacts(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Contact.Security.Email = "security@example.test"
	cfg.Server.Pages.Contact.Enabled = true
	cfg.Web.Security.Expires = "2030-01-01T00:00:00Z"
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
		"Expires: 2030-01-01T00:00:00Z",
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

	for _, path := range []string{
		"/server/security",
		"/server/security/policy",
		"/server/security/thanks",
		"/server/security/report-received?tracking_id=sec_0123456789abcdef&ack_sent=1",
		"/server/contact/received",
	} {
		pageJSON := httptest.NewRecorder()
		pageRequest := httptest.NewRequest(http.MethodGet, path, nil)
		pageRequest.Header.Set("Accept", "application/json")
		h.SecurityWeb().ServeHTTP(pageJSON, pageRequest)

		apiJSON := httptest.NewRecorder()
		apiRequest := httptest.NewRequest(http.MethodGet, cfg.APIBasePath()+path, nil)
		apiRequest.Header.Set("Accept", "application/json")
		h.API().ServeHTTP(apiJSON, apiRequest)
		if pageJSON.Code != apiJSON.Code || pageJSON.Body.String() != apiJSON.Body.String() {
			t.Errorf("JSON page %s = %d %q, paired API = %d %q", path, pageJSON.Code, pageJSON.Body.String(), apiJSON.Code, apiJSON.Body.String())
		}
	}
}

func TestSecurityTextOperatorOverrideAndHead(t *testing.T) {
	cfg := config.DefaultConfig()
	pages, err := template.New()
	if err != nil {
		t.Fatalf("template.New: %v", err)
	}
	h := NewPublicSecurityHandler(cfg, pages, func(context.Context, string, time.Time) (string, int64, bool, error) {
		return "0123456789abcdef", 8, true, nil
	}, func(context.Context) ([]SecurityThanksEntry, error) { return nil, nil }, func(*http.Request) (string, string) {
		return "https", "https://example.test"
	})
	dataDir := projectScopedTempDir(t)
	if err := os.MkdirAll(filepath.Join(dataDir, "web", ".well-known"), 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	const override = "Contact: https://reports.example.test/custom\nExpires: 2030-01-01T00:00:00Z\n"
	if err := os.WriteFile(filepath.Join(dataDir, "web", ".well-known", "security.txt"), []byte(override), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	h.SetWellKnownDataDir(dataDir)
	get := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(get, httptest.NewRequest(http.MethodGet, "https://example.test/.well-known/security.txt", nil))
	if get.Code != http.StatusOK || get.Body.String() != override || h.WellKnownSource(httptest.NewRequest(http.MethodGet, "https://example.test/.well-known/security.txt", nil), "security.txt") != "data-dir override" {
		t.Fatalf("GET override = %d %q", get.Code, get.Body.String())
	}
	if source := h.WellKnownSource(httptest.NewRequest(http.MethodGet, "https://example.test/.well-known/pgp-key.asc", nil), "pgp-key.asc"); source != "config-backed" {
		t.Fatalf("PGP source = %q", source)
	}
	head := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(head, httptest.NewRequest(http.MethodHead, "https://example.test/.well-known/security.txt", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Length") != strconv.Itoa(len(override)) {
		t.Fatalf("HEAD override = %d length=%q body=%q", head.Code, head.Header().Get("Content-Length"), head.Body.String())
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

func TestI2PPublicContactResponsesOmitConfiguredEmails(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.Pages.Contact.Enabled = true
	cfg.Server.Contact.Abuse.Email = "abuse@example.test"
	cfg.Server.Contact.General.Email = "general@example.test"
	cfg.Server.Contact.Security.Email = "security@example.test"
	cfg.Server.Tor.ContactEmail = "tor@example.onion"
	pages, err := template.New()
	if err != nil {
		t.Fatalf("template.New: %v", err)
	}
	h := NewPublicSecurityHandler(cfg, pages, func(context.Context, string, time.Time) (string, int64, bool, error) {
		return "0123456789abcdef", 8, true, nil
	}, nil, func(*http.Request) (string, string) { return "http", "http://site.b32.i2p" })
	h.SetContactProviders(nil, nil, func(context.Context, string, string) (string, bool, error) {
		return "signature", true, nil
	}, func(context.Context) (string, string, error) {
		return "captcha-id", "question", nil
	}, nil, nil, nil, nil, nil)

	securityText := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(securityText, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if securityText.Code != http.StatusOK || strings.Contains(securityText.Body.String(), "mailto:") {
		t.Fatalf("I2P security.txt = %d: %s", securityText.Code, securityText.Body.String())
	}

	contactJSON := httptest.NewRecorder()
	contactRequest := httptest.NewRequest(http.MethodGet, "/server/contact?type=abuse", nil)
	contactRequest.Header.Set("Accept", "application/json")
	h.SecurityWeb().ServeHTTP(contactJSON, contactRequest)
	if contactJSON.Code != http.StatusOK || !strings.Contains(contactJSON.Body.String(), `"abuse_email": ""`) {
		t.Fatalf("I2P contact JSON = %d: %s", contactJSON.Code, contactJSON.Body.String())
	}
	for _, email := range []string{"abuse@example.test", "general@example.test", "security@example.test", "tor@example.onion"} {
		if strings.Contains(contactJSON.Body.String(), email) {
			t.Errorf("I2P contact JSON exposed %q: %s", email, contactJSON.Body.String())
		}
	}
	contactHTML := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(contactHTML, httptest.NewRequest(http.MethodGet, "/server/contact?type=abuse", nil))
	if contactHTML.Code != http.StatusOK {
		t.Fatalf("I2P contact HTML = %d: %s", contactHTML.Code, contactHTML.Body.String())
	}
	for _, email := range []string{"abuse@example.test", "general@example.test", "security@example.test", "tor@example.onion"} {
		if strings.Contains(contactHTML.Body.String(), email) {
			t.Errorf("I2P contact page exposed %q: %s", email, contactHTML.Body.String())
		}
	}

	torHandler := NewPublicSecurityHandler(cfg, pages, func(context.Context, string, time.Time) (string, int64, bool, error) {
		return "0123456789abcdef", 8, true, nil
	}, nil, func(*http.Request) (string, string) { return "http", "http://hidden.onion" })
	torHandler.SetContactProviders(nil, nil, func(context.Context, string, string) (string, bool, error) {
		return "signature", true, nil
	}, func(context.Context) (string, string, error) {
		return "captcha-id", "question", nil
	}, nil, nil, nil, nil, nil)
	torContact := httptest.NewRecorder()
	torRequest := httptest.NewRequest(http.MethodGet, "/server/contact?type=abuse", nil)
	torRequest.Header.Set("Accept", "application/json")
	torHandler.SecurityWeb().ServeHTTP(torContact, torRequest)
	if torContact.Code != http.StatusOK || !strings.Contains(torContact.Body.String(), "tor@example.onion") {
		t.Fatalf("Tor contact JSON omitted configured Tor contact: %d %s", torContact.Code, torContact.Body.String())
	}
	for _, email := range []string{"abuse@example.test", "general@example.test", "security@example.test"} {
		if strings.Contains(torContact.Body.String(), email) {
			t.Errorf("Tor contact JSON exposed clearnet address %q: %s", email, torContact.Body.String())
		}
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

func TestSecurityReportStatusRejectsJSONWithoutReadingReport(t *testing.T) {
	ts := newTestServer(t)
	called := false
	ts.handler.SetContactProviders(nil, func(context.Context, string, string, bool) (SecurityStatus, error) {
		called = true
		return SecurityStatus{Status: "triaged"}, nil
	}, nil, nil, nil, nil, nil, nil, nil)
	request := httptest.NewRequest(http.MethodGet, "/server/security/report/sec_0123456789abcdef?token=secret", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	ts.handler.SecurityWeb().ServeHTTP(response, request)
	if response.Code != http.StatusNotAcceptable || !strings.Contains(response.Body.String(), `"error": "NOT_ACCEPTABLE"`) {
		t.Fatalf("JSON report-status response = %d: %s", response.Code, response.Body.String())
	}
	if called {
		t.Fatal("JSON report-status request read the one-shot report token")
	}
}
