package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
)

func TestFirewallPageRequiresAdminAndShowsProtectionStatus(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	path := h.config.AdminBasePath() + "/security/firewall"
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
	if response.Code != http.StatusSeeOther {
		t.Fatalf("anonymous firewall page response = %d", response.Code)
	}
	session := createAdmin(t, svc, setupToken)
	h.config.Server.RateLimit.Read = config.RateBucket{Requests: 137, Window: config.Duration(time.Minute)}
	h.config.Server.RateLimit.Write = config.RateBucket{Requests: 11, Window: config.Duration(time.Minute)}
	h.config.Server.RateLimit.Health = config.RateBucket{Requests: 90, Window: config.Duration(time.Minute)}
	h.config.Server.RateLimit.Auth.Login = config.RateBucket{Requests: 5, Window: config.Duration(5 * time.Minute)}
	h.config.Server.RateLimit.Auth.PasswordReset = config.RateBucket{Requests: 3, Window: config.Duration(time.Hour)}
	h.config.Server.RateLimit.Auth.Registration = config.RateBucket{Requests: 7, Window: config.Duration(time.Hour)}
	h.config.Server.RateLimit.GlobalBurst = 240
	h.config.Server.Security.Blocklists.Enabled = true
	h.config.Server.GeoIP.DenyCountries = []string{"US", "CA"}
	h.geoIPDatabases = func() []GeoIPDatabaseState { return []GeoIPDatabaseState{{ID: "country"}} }

	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response = httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authorized firewall page response = %d, body %s", response.Code, response.Body.String())
	}
	for _, want := range []string{
		"Firewall overview", "Rate limits", "137 / 1m0s", "11 / 1m0s", "5 / 5m0s", "240",
		"Blocklists", "Enabled", "GeoIP country rules", "Configured country rules: 2",
		"Blocked IPs", "/security/allowlist", "/security/locked-accounts",
	} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("firewall page omitted %q: %s", want, response.Body.String())
		}
	}
}
