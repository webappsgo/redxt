package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAdminDNSMigrationTargetSettingRendersAndPersists(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	path := h.config.AdminBasePath() + "/settings"
	page := httptest.NewRequest(http.MethodGet, path, nil)
	page.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	pageResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `name="allow_private_dns_migration_targets"`) || !strings.Contains(pageResponse.Body.String(), "Loopback, link-local, carrier-grade NAT") {
		t.Fatalf("DNS migration setting page = %d (%s)", pageResponse.Code, pageResponse.Body.String())
	}
	form := url.Values{
		"application_name":                    {h.config.Server.ApplicationName},
		"application_tagline":                 {h.config.Server.ApplicationTagline},
		"pxe_max_upload_bytes":                {h.config.Server.PXE.MaxUploadBytes.String()},
		"allow_private_dns_migration_targets": {"on"},
	}
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !h.config.DNS.Migration.AllowPrivateTargets {
		t.Fatalf("save private migration target setting = status %d, enabled %t", response.Code, h.config.DNS.Migration.AllowPrivateTargets)
	}
}
