package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/config"
)

func TestWebAdminPagesRequireAdminAndRenderRoutes(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	h.SetWellKnownPreview(func(_ *http.Request, name string) (string, string, string, string, error) {
		if name == "pgp-key.asc" {
			return "application/pgp-keys", "public key body\n", "config-backed", "available", nil
		}
		return "text/plain", "Contact: https://reports.example.test/form\nPreferred-Languages: en\n", "generated", "available", nil
	})
	mux := h.Web()
	base := h.config.AdminBasePath() + "/web"
	for _, suffix := range []string{"", "/robots", "/security", "/well-known"} {
		path := base + suffix
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, response.Code, response.Body.String())
		}
		if suffix == "/security" && (!strings.Contains(response.Body.String(), "Contact: https://reports.example.test/form") || !strings.Contains(response.Body.String(), "readonly")) {
			t.Fatalf("security page did not show the exact read-only preview: %s", response.Body.String())
		}
		if suffix == "/robots" && (!strings.Contains(response.Body.String(), "User-agent: *") || !strings.Contains(response.Body.String(), "Sitemap: ") || !strings.Contains(response.Body.String(), "readonly")) {
			t.Fatalf("robots page did not show the generated read-only preview: %s", response.Body.String())
		}
		if suffix == "/well-known" && (!strings.Contains(response.Body.String(), "<table>") || !strings.Contains(response.Body.String(), "Required") || !strings.Contains(response.Body.String(), "Optional") || !strings.Contains(response.Body.String(), "Config-backed") || !strings.Contains(response.Body.String(), "404")) {
			t.Fatalf("well-known page did not show its full metadata table: %s", response.Body.String())
		}
	}
	for _, suffix := range []string{"/robots", "/security"} {
		request := httptest.NewRequest(http.MethodGet, base+suffix, nil)
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized && response.Code != http.StatusSeeOther && response.Code != http.StatusFound {
			t.Fatalf("unauthenticated GET %s = %d", suffix, response.Code)
		}
	}
}

func TestWebAdminSettingsFormSavesAndRejectsInvalidCORS(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	request := func(cors string, includeToggles bool) *httptest.ResponseRecorder {
		values := url.Values{"cors": {cors}}
		if includeToggles {
			values.Set("clear_site_data_on_logout", "true")
			values.Set("clear_site_data_on_account_delete", "true")
			values.Set("clear_site_data_on_consent_withdrawal", "true")
			values.Set("clear_site_data_execution_contexts", "true")
			values.Set("healthz_root_enabled", "true")
		}
		httpRequest := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/web", strings.NewReader(values.Encode()))
		httpRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		httpRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		response := httptest.NewRecorder()
		h.Web().ServeHTTP(response, httpRequest)
		return response
	}

	if response := request("https://example.test", true); response.Code != http.StatusSeeOther {
		t.Fatalf("valid web settings form = %d: %s", response.Code, response.Body.String())
	}
	if h.config.Web.CORS != "https://example.test" || !h.config.Web.Headers.ClearSiteDataOnLogout || !h.config.Web.Headers.ClearSiteDataOnAccountDelete || !h.config.Web.Headers.ClearSiteDataOnConsentWithdrawal || !h.config.Web.Headers.ClearSiteDataExecutionContexts || !h.config.Server.Healthz.Root.Enabled {
		t.Fatalf("web settings were not saved: web=%+v root health=%+v", h.config.Web, h.config.Server.Healthz.Root)
	}
	if response := request("not a URL", false); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid CORS form = %d: %s", response.Code, response.Body.String())
	}
	if h.config.Web.CORS != "https://example.test" || !h.config.Web.Headers.ClearSiteDataOnLogout || !h.config.Server.Healthz.Root.Enabled {
		t.Fatalf("invalid form changed saved values: web=%+v root health=%+v", h.config.Web, h.config.Server.Healthz.Root)
	}
}

func TestWebAdminRobotsAndSecurityFormsSaveAndRejectInvalidValues(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	mux := h.Web()
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		return response
	}
	robotsPath := h.config.AdminBasePath() + "/web/robots"
	robots := post(robotsPath, url.Values{"allow": {"/\n/api/"}, "deny": {"/private"}})
	if robots.Code != http.StatusSeeOther || robots.Header().Get("Location") != robotsPath+"?saved=1" {
		t.Fatalf("POST robots = %d location=%q body=%s", robots.Code, robots.Header().Get("Location"), robots.Body.String())
	}
	if strings.Join(h.config.Web.Robots.Allow, ",") != "/,/api/" || strings.Join(h.config.Web.Robots.Deny, ",") != "/private" {
		t.Fatalf("saved robots settings: %+v", h.config.Web.Robots)
	}
	if invalid := post(robotsPath, url.Values{"allow": {"/../secret"}, "deny": {""}}); invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid robots path = %d", invalid.Code)
	}

	securityPath := h.config.AdminBasePath() + "/web/security"
	security := post(securityPath, url.Values{"report_url": {"https://example.test/security"}, "security_email": {"security@example.test"}, "keyservers": {"keys.example.test\nkeys.openpgp.org"}, "expires": {"2030-01-01"}})
	if security.Code != http.StatusSeeOther || security.Header().Get("Location") != securityPath+"?saved=1" {
		t.Fatalf("POST security = %d location=%q body=%s", security.Code, security.Header().Get("Location"), security.Body.String())
	}
	if h.config.Web.Security.ReportURL != "https://example.test/security" || h.config.Server.Contact.Security.Email != "security@example.test" || len(h.config.Web.Security.Keyservers) != 2 || h.config.Web.Security.Expires != "2030-01-01T23:59:59Z" {
		t.Fatalf("saved security settings: %+v contact=%+v", h.config.Web.Security, h.config.Server.Contact.Security)
	}
	if invalid := post(securityPath, url.Values{"report_url": {"http://example.test"}, "security_email": {"bad"}, "keyservers": {"https://keys.example.test"}, "expires": {"not-a-date"}}); invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid security settings = %d", invalid.Code)
	}
}

func TestWebAdminWellKnownPageUsesExactLivePreview(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	h.config.Web.Security = config.WebSecurity{ReportURL: "https://reports.example.test/form"}
	h.SetWellKnownPreview(func(_ *http.Request, name string) (string, string, string, string, error) {
		if name == "security.txt" {
			return "text/plain", "Contact: https://reports.example.test/form\nPreferred-Languages: en\nExpires: 2030-01-01T00:00:00Z\n", "live handler", "available", nil
		}
		if name == "pgp-key.asc" {
			return "application/pgp-keys", "-----BEGIN PGP PUBLIC KEY BLOCK-----\npublic key body\n-----END PGP PUBLIC KEY BLOCK-----\n", "config-backed", "available", nil
		}
		return "text/plain", "# Live public entry\n", "generated", "available", nil
	})
	request := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/web/well-known", nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "security.txt") || !strings.Contains(body, "llms.txt") || !strings.Contains(body, "pgp-key.asc") || !strings.Contains(body, "Generated") {
		t.Fatalf("well-known page = %d: %s", response.Code, body)
	}
	if !strings.Contains(body, "Contact: https://reports.example.test/form") || !strings.Contains(body, "Preferred-Languages: en") || !strings.Contains(body, "public key body") {
		t.Fatalf("well-known page omitted security.txt preview fields: %s", body)
	}
}
