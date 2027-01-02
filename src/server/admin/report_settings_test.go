package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestBrowserReportSettingsPageAndAPIUseSeparateSurface(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	pagePath := h.config.AdminBasePath() + "/security/report-settings"
	pageRequest := httptest.NewRequest(http.MethodGet, pagePath, nil)
	pageRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	pageResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK {
		t.Fatalf("report settings page status = %d, body=%s", pageResponse.Code, pageResponse.Body.String())
	}
	for _, key := range []string{
		"web.reports.rate_limit_per_minute", "web.reports.rate_limit_per_ip_burst",
		"web.csp.reports_enabled", "web.csp.reports_sample_rate",
		"web.headers.nel_enabled", "web.headers.nel_max_age_seconds", "web.headers.nel_include_subdomains", "web.headers.nel_sample_rate",
		"web.headers.server_timing_in_debug_only", "web.headers.honor_gpc",
	} {
		if !strings.Contains(pageResponse.Body.String(), `name="`+key+`"`) {
			t.Errorf("report settings page missing %q", key)
		}
	}

	settingsRequest := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/settings", nil)
	settingsRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	settingsResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(settingsResponse, settingsRequest)
	if settingsResponse.Code != http.StatusOK || strings.Contains(settingsResponse.Body.String(), `name="web.reports.rate_limit_per_minute"`) {
		t.Fatalf("security settings page must retain its original whitelist: status=%d body=%s", settingsResponse.Code, settingsResponse.Body.String())
	}

	values := url.Values{
		"web.reports.rate_limit_per_minute":       {"120"},
		"web.reports.rate_limit_per_ip_burst":     {"20"},
		"web.csp.reports_enabled":                 {"false", "true"},
		"web.csp.reports_sample_rate":             {"0.25"},
		"web.headers.nel_enabled":                 {"false", "true"},
		"web.headers.nel_max_age_seconds":         {"86400"},
		"web.headers.nel_include_subdomains":      {"false", "true"},
		"web.headers.nel_sample_rate":             {"0.5"},
		"web.headers.server_timing_in_debug_only": {"false", "true"},
		"web.headers.honor_gpc":                   {"false", "true"},
	}
	postRequest := httptest.NewRequest(http.MethodPost, pagePath, strings.NewReader(values.Encode()))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	postResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(postResponse, postRequest)
	if postResponse.Code != http.StatusSeeOther || h.config.Web.Reports.RateLimitPerMinute != 120 || h.config.Web.Reports.RateLimitPerIPBurst != 20 || !h.config.Web.CSP.ReportsEnabled || h.config.Web.CSP.ReportsSampleRate != 0.25 || !h.config.Web.Headers.NELEnabled || h.config.Web.Headers.NELMaxAgeSeconds != 86400 || !h.config.Web.Headers.NELIncludeSubdomains || h.config.Web.Headers.NELSampleRate != 0.5 || !h.config.Web.Headers.ServerTimingInDebugOnly || !h.config.Web.Headers.HonorGPC {
		t.Fatalf("report settings POST status=%d config=%+v body=%s", postResponse.Code, h.config.Web, postResponse.Body.String())
	}

	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = operatorToken
	api := jsonAPIForTest(h)
	apiPath := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/report-settings"
	apiRequest := httptest.NewRequest(http.MethodGet, apiPath, nil)
	apiRequest.Header.Set("Authorization", "Bearer "+operatorToken)
	apiResponse := httptest.NewRecorder()
	api.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"rate_limit_per_minute": 120`) || !strings.Contains(apiResponse.Body.String(), `"reports_sample_rate": 0.25`) || !strings.Contains(apiResponse.Body.String(), `"nel_max_age_seconds": 86400`) {
		t.Fatalf("report settings API GET status=%d body=%s", apiResponse.Code, apiResponse.Body.String())
	}
	patchRequest := httptest.NewRequest(http.MethodPatch, apiPath, strings.NewReader(`{"web":{"reports":{"rate_limit_per_minute":180},"csp":{"reports_sample_rate":0.75},"headers":{"nel_enabled":false,"nel_sample_rate":0.1,"server_timing_in_debug_only":false,"honor_gpc":false}}}`))
	patchRequest.Header.Set("Authorization", "Bearer "+operatorToken)
	patchRequest.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	api.ServeHTTP(patchResponse, patchRequest)
	if patchResponse.Code != http.StatusOK || h.config.Web.Reports.RateLimitPerMinute != 180 || h.config.Web.CSP.ReportsSampleRate != 0.75 || h.config.Web.Headers.NELEnabled || h.config.Web.Headers.NELSampleRate != 0.1 || h.config.Web.Headers.ServerTimingInDebugOnly || h.config.Web.Headers.HonorGPC {
		t.Fatalf("report settings API PATCH status=%d config=%+v body=%s", patchResponse.Code, h.config.Web, patchResponse.Body.String())
	}
	invalidRequest := httptest.NewRequest(http.MethodPatch, apiPath, strings.NewReader(`{"web":{"csp":{"reports_sample_rate":1.01}}}`))
	invalidRequest.Header.Set("Authorization", "Bearer "+operatorToken)
	invalidRequest.Header.Set("Content-Type", "application/json")
	invalidResponse := httptest.NewRecorder()
	api.ServeHTTP(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusUnprocessableEntity || h.config.Web.CSP.ReportsSampleRate != 0.75 {
		t.Fatalf("invalid report settings PATCH status=%d rate=%g body=%s", invalidResponse.Code, h.config.Web.CSP.ReportsSampleRate, invalidResponse.Body.String())
	}
}
