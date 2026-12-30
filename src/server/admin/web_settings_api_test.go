package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestAdminWebSettingsAPIPatchAndRead(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	h.config.Server.Token = token
	h.SetWellKnownPreview(func(_ *http.Request, name string) (string, string, string, string, error) {
		return "text/plain; charset=utf-8", "rendered " + name, "generated", "available", nil
	})
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/web"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		return response
	}
	read := call(http.MethodGet, base, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"well_known"`) {
		t.Fatalf("GET web: status=%d body=%s", read.Code, read.Body.String())
	}
	updated := call(http.MethodPatch, base, `{"web":{"cors":"https://example.test","headers":{"clear_site_data_on_logout":false}},"healthz":{"root":{"enabled":true}}}`)
	if updated.Code != http.StatusOK || h.config.Web.CORS != "https://example.test" || h.config.Web.Headers.ClearSiteDataOnLogout || !h.config.Server.Healthz.Root.Enabled {
		t.Fatalf("PATCH web: status=%d body=%s config=%+v", updated.Code, updated.Body.String(), h.config.Web)
	}
	if invalid := call(http.MethodPatch, base, `{"web":{"cors":"not a url"}}`); invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid CORS status=%d body=%s", invalid.Code, invalid.Body.String())
	}
}

func TestAdminWebRobotsAndSecurityAPIPatchAndPreview(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	h.config.Server.Token = token
	h.SetWellKnownPreview(func(_ *http.Request, name string) (string, string, string, string, error) {
		return "text/plain; charset=utf-8", "Contact: https://reports.example.test/form\nExpires: 2030-01-01T00:00:00Z\n", "generated", "available", nil
	})
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/web"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, request)
		return response
	}
	robots := call(http.MethodPatch, base+"/robots", `{"allow":["/","/api/"],"deny":["/private"]}`)
	if robots.Code != http.StatusOK || strings.Join(h.config.Web.Robots.Allow, ",") != "/,/api/" {
		t.Fatalf("PATCH robots: status=%d body=%s config=%+v", robots.Code, robots.Body.String(), h.config.Web.Robots)
	}
	if invalid := call(http.MethodPatch, base+"/robots", `{"allow":["/../secret"]}`); invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid robots path status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	cleared := call(http.MethodPatch, base+"/robots", `{"allow":[],"deny":[]}`)
	if cleared.Code != http.StatusOK || len(h.config.Web.Robots.Allow) != 0 || len(h.config.Web.Robots.Deny) != 0 {
		t.Fatalf("clear robots rules: status=%d body=%s config=%+v", cleared.Code, cleared.Body.String(), h.config.Web.Robots)
	}
	security := call(http.MethodPatch, base+"/security", `{"contact":["https://reports.example.test/form","mailto:security@example.test"],"expires":"2030-01-01T00:00:00Z","keyservers":["keys.example.test"]}`)
	if security.Code != http.StatusOK || h.config.Web.Security.ReportURL != "https://reports.example.test/form" || h.config.Server.Contact.Security.Email != "security@example.test" {
		t.Fatalf("PATCH security: status=%d body=%s config=%+v", security.Code, security.Body.String(), h.config.Web.Security)
	}
	multipleReports := call(http.MethodPatch, base+"/security", `{"contact":["https://one.example.test/report","https://two.example.test/report"]}`)
	if multipleReports.Code != http.StatusUnprocessableEntity || h.config.Web.Security.ReportURL != "https://reports.example.test/form" {
		t.Fatalf("multiple report contacts: status=%d body=%s config=%+v", multipleReports.Code, multipleReports.Body.String(), h.config.Web.Security)
	}
	preview := call(http.MethodGet, base+"/security/preview", "")
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "Contact: https://reports.example.test/form") {
		t.Fatalf("GET security preview: status=%d body=%s", preview.Code, preview.Body.String())
	}
	unknown := call(http.MethodGet, base+"/well-known/preview/unknown.txt", "")
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown well-known preview status=%d body=%s", unknown.Code, unknown.Body.String())
	}
	unauthorizedRequest := httptest.NewRequest(http.MethodGet, base+"/robots/preview", nil)
	unauthorized := httptest.NewRecorder()
	api.ServeHTTP(unauthorized, unauthorizedRequest)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated robots preview status=%d body=%s", unauthorized.Code, unauthorized.Body.String())
	}
}
