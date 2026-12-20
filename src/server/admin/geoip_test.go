package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/security"
)

func TestAdminGeoIPAPIPatchesPolicyAndRejectsInvalidFields(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatalf("generate operator token: %v", err)
	}
	h.config.Server.Token = operatorToken
	updated := false
	h.geoIPPolicyChanged = func(policy config.GeoIP) { updated = policy.UnknownBehavior == "block" }
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/network/geoip"

	patch := httptest.NewRequest(http.MethodPatch, base, strings.NewReader(`{"deny_countries":["CN"],"unknown_behavior":"block","presets":{"restricted":["CN"]}}`))
	patch.Header.Set("Authorization", "Bearer "+operatorToken)
	patch.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	api.ServeHTTP(response, patch)
	if response.Code != http.StatusOK || !updated || len(h.config.Server.GeoIP.DenyCountries) != 1 || h.config.Server.GeoIP.UnknownBehavior != "block" {
		t.Fatalf("PATCH GeoIP: status=%d updated=%v policy=%+v body=%s", response.Code, updated, h.config.Server.GeoIP, response.Body.String())
	}
	var body struct {
		Data geoIPAPIView `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.Data.Databases) != 0 {
		t.Fatalf("unexpected database state without provider: %+v", body.Data.Databases)
	}

	invalid := httptest.NewRequest(http.MethodPatch, base, strings.NewReader(`{"unknown_behavior":"sometimes"}`))
	invalid.Header.Set("Authorization", "Bearer "+operatorToken)
	invalid.Header.Set("Content-Type", "application/json")
	bad := httptest.NewRecorder()
	api.ServeHTTP(bad, invalid)
	if bad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid policy status=%d body=%s, want 422", bad.Code, bad.Body.String())
	}

	unknown := httptest.NewRequest(http.MethodPatch, base, strings.NewReader(`{"enable":true}`))
	unknown.Header.Set("Authorization", "Bearer "+operatorToken)
	unknown.Header.Set("Content-Type", "application/json")
	unknownResponse := httptest.NewRecorder()
	api.ServeHTTP(unknownResponse, unknown)
	if unknownResponse.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d body=%s, want 400", unknownResponse.Code, unknownResponse.Body.String())
	}
}

func TestGeoIPPolicyFormParsing(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("deny_countries=cn%2C+us&allow_countries=GB&unknown_behavior=allow&tor_behavior=block&content_restrictions=%7B%7D&presets=de%3A+DE%2C+AT"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		t.Fatal(err)
	}
	policy, err := geoIPPolicyFromForm(request, config.GeoIP{})
	if err != nil {
		t.Fatalf("parse form: %v", err)
	}
	if strings.Join(policy.DenyCountries, ",") != "CN,US" || policy.TorBehavior != "block" || strings.Join(policy.Presets["de"], ",") != "DE,AT" {
		t.Fatalf("parsed policy = %+v", policy)
	}
}

func TestGeoIPAdminPageShowsPolicyDatabaseDetailsAndPresetLoader(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	h.config.Server.I18n.Enabled = true
	h.config.Server.GeoIP.Presets = map[string][]string{"north_america": {"CA", "US"}}
	buildAt := time.Date(2026, time.January, 5, 14, 3, 7, 0, time.UTC)
	h.geoIPDatabases = func() []GeoIPDatabaseState {
		return []GeoIPDatabaseState{{File: "user-country.mmdb", DatabaseType: "Country", BuildEpoch: uint(buildAt.Unix()), Size: 123, LastUpdated: "2026-12-01T03:00:00Z"}}
	}
	sessionToken := createAdmin(t, svc, setupToken)
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/network/geoip?preset=allow:north_america", nil)
	req.Host = "redxt-example.onion"
	req.Header.Set("Accept-Language", "de")
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: sessionToken})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("GET GeoIP page status=%d body=%s", response.Code, response.Body.String())
	}
	for _, want := range []string{"user-country.mmdb", "Country", "123 Byte", `<time datetime="2026-01-05T14:03:07Z">05.01.2026 14:03:07 UTC</time>`, `<time datetime="2026-12-01T03:00:00Z">01.12.2026 03:00:00 UTC</time>`, `name="preset"`, `name="content_restrictions"`, `value="allow:north_america" selected`} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("GeoIP page is missing %q", want)
		}
	}
}
