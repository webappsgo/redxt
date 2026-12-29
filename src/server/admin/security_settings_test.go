package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestSecurityAuthPageRequiresAdminAndRendersSettings(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	web := h.Web()
	response := httptest.NewRecorder()
	web.ServeHTTP(response, httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/auth", nil))
	if response.Code != http.StatusSeeOther {
		t.Fatalf("anonymous security settings response = %d", response.Code)
	}
	session := createAdmin(t, svc, setupToken)
	req := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/auth", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response = httptest.NewRecorder()
	web.ServeHTTP(response, req)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="min_length"`) || !strings.Contains(response.Body.String(), `name="permanent_lock_attempts"`) || !strings.Contains(response.Body.String(), `name="session.admin.idle_timeout"`) || !strings.Contains(response.Body.String(), `name="session.user.idle_timeout"`) || !strings.Contains(response.Body.String(), `name="session.extend_on_activity" value="1" checked`) || !strings.Contains(response.Body.String(), `name="mfa.enabled"`) || !strings.Contains(response.Body.String(), `name="mfa.methods" value="totp" checked`) {
		t.Fatalf("authorized security settings response = %d, body %s", response.Code, response.Body.String())
	}
	for _, name := range []string{"require_uppercase", "require_lowercase", "require_number", "require_special", "session.extend_on_activity", "mfa.enabled"} {
		hidden := strings.Index(response.Body.String(), `type="hidden" name="`+name+`" value="0"`)
		checkbox := strings.Index(response.Body.String(), `type="checkbox" name="`+name+`"`)
		if hidden < 0 || checkbox < 0 || hidden > checkbox {
			t.Errorf("toggle %q lacks a preceding hidden false value", name)
		}
	}
}

func TestRequiredAdminMFAEnforcesEnrollmentBeforeProtectedPages(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	h.config.Server.Security.MFA.Enabled = true
	web := h.Web()
	protectedPath := h.config.AdminBasePath() + "/security/auth"
	request := httptest.NewRequest(http.MethodGet, protectedPath, nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	web.ServeHTTP(response, request)
	wantSetupPath := h.config.AdminBasePath() + "/site-manager/profile/security"
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != wantSetupPath {
		t.Fatalf("protected page without MFA = %d location=%q, want redirect to %q", response.Code, response.Header().Get("Location"), wantSetupPath)
	}
	setup := httptest.NewRequest(http.MethodGet, wantSetupPath, nil)
	setup.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response = httptest.NewRecorder()
	web.ServeHTTP(response, setup)
	if response.Code != http.StatusOK {
		t.Fatalf("MFA enrollment page = %d: %s", response.Code, response.Body.String())
	}
}

func TestSecurityAuthPageSavesSessionIdleTimeoutsWithoutJavaScript(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	web := h.Web()
	pageRequest := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/auth", nil)
	pageRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	page := httptest.NewRecorder()
	web.ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK {
		t.Fatalf("GET security auth = %d: %s", page.Code, page.Body.String())
	}
	marker := `name="csrf_token" value="`
	start := strings.Index(page.Body.String(), marker)
	if start < 0 {
		t.Fatal("security auth form has no CSRF token")
	}
	csrfStart := start + len(marker)
	csrfEnd := strings.Index(page.Body.String()[csrfStart:], `"`)
	if csrfEnd < 0 {
		t.Fatal("security auth form has a malformed CSRF token")
	}
	csrf := page.Body.String()[csrfStart : csrfStart+csrfEnd]
	form := url.Values{
		"csrf_token":                 {csrf},
		"min_length":                 {"8"},
		"max_age_days":               {"0"},
		"history_count":              {"0"},
		"soft_lock_attempts":         {"5"},
		"soft_lock_window":           {"15m"},
		"soft_lock_duration":         {"15m"},
		"hard_lock_attempts":         {"10"},
		"hard_lock_window":           {"1h"},
		"hard_lock_duration":         {"1h"},
		"permanent_lock_attempts":    {"15"},
		"permanent_lock_window":      {"24h"},
		"session.admin.idle_timeout": {"2h"},
		"session.user.idle_timeout":  {"3h"},
		"mfa.enabled":                {"1"},
		"mfa.methods":                {"passkey"},
	}
	postRequest := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/security/auth", strings.NewReader(form.Encode()))
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	postRequest.AddCookie(&http.Cookie{Name: middleware.DefaultCSRFCookie, Value: csrf})
	response := httptest.NewRecorder()
	web.ServeHTTP(response, postRequest)
	if response.Code != http.StatusSeeOther || h.config.Server.Session.Admin.IdleTimeout.Duration() != 2*time.Hour || h.config.Server.Session.User.IdleTimeout.Duration() != 3*time.Hour || h.config.Server.Session.ExtendOnActivity || !h.config.Server.Security.MFA.Enabled || strings.Join(h.config.Server.Security.MFA.Methods, ",") != "passkey" {
		t.Fatalf("POST security auth = %d, admin=%s user=%s extend=%t mfa=%+v body=%s", response.Code, h.config.Server.Session.Admin.IdleTimeout, h.config.Server.Session.User.IdleTimeout, h.config.Server.Session.ExtendOnActivity, h.config.Server.Security.MFA, response.Body.String())
	}
}

func TestSecurityAuthAPIReadsPatchesAndAuditsSettings(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = operatorToken
	var event string
	h.audit = func(name, _ string, _ map[string]any, success bool) {
		if success {
			event = name
		}
	}
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/auth"
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, base, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+operatorToken)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	read := request(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"min_length": 8`) || !strings.Contains(read.Body.String(), `"soft_lock_window": "15m0s"`) || strings.Count(read.Body.String(), `"idle_timeout": "24h0m0s"`) != 2 || !strings.Contains(read.Body.String(), `"extend_on_activity": true`) {
		t.Fatalf("GET security auth = %d, body %s", read.Code, read.Body.String())
	}
	patch := `{"password":{"min_length":14,"require_uppercase":true},"account_lockout":{"soft_lock_attempts":6,"hard_lock_attempts":11,"permanent_lock_attempts":16,"soft_lock_window":"20m","soft_lock_duration":"20m"},"session":{"admin":{"idle_timeout":"2h"},"user":{"idle_timeout":"3h"},"extend_on_activity":false},"mfa":{"enabled":true,"methods":["totp","passkey"]}}`
	updated := request(http.MethodPatch, patch)
	if updated.Code != http.StatusOK || h.config.Server.Security.Password.MinLength != 14 || !h.config.Server.Security.Password.RequireUppercase || h.config.Server.Security.AccountLockout.SoftLockAttempts != 6 || h.config.Server.Session.Admin.IdleTimeout.Duration() != 2*time.Hour || h.config.Server.Session.User.IdleTimeout.Duration() != 3*time.Hour || h.config.Server.Session.ExtendOnActivity || !h.config.Server.Security.MFA.Enabled || strings.Join(h.config.Server.Security.MFA.Methods, ",") != "totp,passkey" || event != "security.auth.settings_updated" {
		t.Fatalf("PATCH security auth = %d, password=%+v lockout=%+v audit=%q body=%s", updated.Code, h.config.Server.Security.Password, h.config.Server.Security.AccountLockout, event, updated.Body.String())
	}
	invalid := request(http.MethodPatch, `{"password":{"min_length":7}}`)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid policy status = %d, body %s", invalid.Code, invalid.Body.String())
	}
	unknown := request(http.MethodPatch, `{"password":{"unknown":true}}`)
	if unknown.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown field status = %d, body %s", unknown.Code, unknown.Body.String())
	}
	invalidSession := request(http.MethodPatch, `{"session":{"admin":{"idle_timeout":"31d"}}}`)
	if invalidSession.Code != http.StatusUnprocessableEntity || h.config.Server.Session.Admin.IdleTimeout.Duration() != 2*time.Hour {
		t.Fatalf("invalid session timeout status = %d, value=%s body=%s", invalidSession.Code, h.config.Server.Session.Admin.IdleTimeout, invalidSession.Body.String())
	}
	invalidMFA := request(http.MethodPatch, `{"mfa":{"methods":["unknown"]}}`)
	if invalidMFA.Code != http.StatusUnprocessableEntity || strings.Join(h.config.Server.Security.MFA.Methods, ",") != "totp,passkey" {
		t.Fatalf("invalid MFA methods status = %d, methods=%v body=%s", invalidMFA.Code, h.config.Server.Security.MFA.Methods, invalidMFA.Body.String())
	}
}

func TestSecuritySettingsAPIUsesItsOwnWhitelist(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = operatorToken
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/settings"
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, base, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+operatorToken)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	read := request(http.MethodGet, "")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"settings"`) || !strings.Contains(read.Body.String(), `"limit"`) || !strings.Contains(read.Body.String(), `"soft_lock_duration": 900`) || !strings.Contains(read.Body.String(), `"strict"`) || !strings.Contains(read.Body.String(), `"auth_failures"`) || !strings.Contains(read.Body.String(), `"file_upload"`) {
		t.Fatalf("GET security settings = %d, body %s", read.Code, read.Body.String())
	}
	if strings.Contains(read.Body.String(), `"rate_limit_per_minute"`) || strings.Contains(read.Body.String(), `"nel_enabled"`) {
		t.Fatalf("browser report settings leaked into the security settings whitelist: %s", read.Body.String())
	}
	updated := request(http.MethodPatch, `{"limit":{"read":{"requests":240,"window":30},"strict":{"requests":15,"window":600},"auth_failures":{"requests":7,"window":1200,"prefix_requests":25,"global_requests":1100},"file_upload":{"requests":12,"window":7200}},"web":{"cors":"","csp":{"enabled":false},"hsts":{"max_age_seconds":3600}},"security":{"account_lockout":{"soft_lock_duration":1200},"ip_block":{"first_duration":7200}}}`)
	if updated.Code != http.StatusOK || h.config.Server.RateLimit.Read.Requests != 240 || time.Duration(h.config.Server.RateLimit.Read.Window).Seconds() != 30 || h.config.Limit.Strict.Requests != 15 || h.config.Limit.Strict.Window != 600 || h.config.Limit.AuthFailures.Requests != 7 || h.config.Limit.AuthFailures.Window != 1200 || h.config.Limit.AuthFailures.PrefixRequests != 25 || h.config.Limit.AuthFailures.GlobalRequests != 1100 || h.config.Server.RateLimit.Auth.Login.Requests != 7 || h.config.Limit.FileUpload.Requests != 12 || h.config.Limit.FileUpload.Window != 7200 || h.config.Web.HSTS.MaxAge != 3600 || h.config.Web.CSP.Enabled || h.config.Web.CORS != "" || time.Duration(h.config.Server.Security.AccountLockout.SoftLockDuration).Seconds() != 1200 || time.Duration(h.config.Server.Security.IPBlock.FirstDuration).Seconds() != 7200 {
		t.Fatalf("PATCH security settings = %d, limit=%+v HSTS=%+v body=%s", updated.Code, h.config.Server.RateLimit.Read, h.config.Web.HSTS, updated.Body.String())
	}
	persisted, err := os.ReadFile(h.config.Path())
	if err != nil {
		t.Fatalf("read persisted settings: %v", err)
	}
	if !strings.Contains(string(persisted), "limit:") || !strings.Contains(string(persisted), "requests: 240") || strings.Contains(string(persisted), "rate_limit:") {
		t.Fatalf("settings were not persisted under the canonical limit.* tree:\n%s", persisted)
	}
	unknown := request(http.MethodPatch, `{"limit":{"unknown":1}}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown setting status = %d, body %s", unknown.Code, unknown.Body.String())
	}
	invalid := request(http.MethodPatch, `{"limit":{"read":{"requests":300,"window":86401}}}`)
	if invalid.Code != http.StatusUnprocessableEntity || h.config.Server.RateLimit.Read.Requests != 240 {
		t.Fatalf("invalid setting status = %d, body %s", invalid.Code, invalid.Body.String())
	}
	invalidCORS := request(http.MethodPatch, `{"web":{"cors":"https://example.test/path"}}`)
	if invalidCORS.Code != http.StatusUnprocessableEntity || h.config.Web.CORS != "" {
		t.Fatalf("invalid CORS setting status = %d, cors=%q body=%s", invalidCORS.Code, h.config.Web.CORS, invalidCORS.Body.String())
	}
	invalidStrict := request(http.MethodPatch, `{"limit":{"strict":{"window":86401}}}`)
	if invalidStrict.Code != http.StatusUnprocessableEntity || h.config.Limit.Strict.Window != 600 {
		t.Fatalf("invalid strict window status = %d, window=%d body=%s", invalidStrict.Code, h.config.Limit.Strict.Window, invalidStrict.Body.String())
	}
	unsupportedReports := request(http.MethodPatch, `{"web":{"reports":{"rate_limit_per_minute":120}}}`)
	if unsupportedReports.Code != http.StatusBadRequest {
		t.Fatalf("browser report settings must remain outside the security settings whitelist: status=%d body=%s", unsupportedReports.Code, unsupportedReports.Body.String())
	}
}

func TestSecuritySettingsAPIErrorContract(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	operatorToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = operatorToken
	api := jsonAPIForTest(h)
	base := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/settings"
	initialRequests := h.config.Server.RateLimit.Read.Requests
	initialWindow := h.config.Server.RateLimit.Read.Window
	request := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPatch, base, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+operatorToken)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{name: "malformed JSON", body: `{"limit":`, want: http.StatusBadRequest},
		{name: "multiple JSON values", body: `{} {}`, want: http.StatusBadRequest},
		{name: "unknown key", body: `{"limit":{"other":1}}`, want: http.StatusBadRequest},
		{name: "wrong value type", body: `{"limit":{"read":{"requests":"240"}}}`, want: http.StatusUnprocessableEntity},
		{name: "out of range value", body: `{"limit":{"read":{"requests":240,"window":86401}}}`, want: http.StatusUnprocessableEntity},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := request(tc.body)
			if response.Code != tc.want {
				t.Fatalf("PATCH status = %d, want %d, body %s", response.Code, tc.want, response.Body.String())
			}
			if !strings.Contains(response.Body.String(), `"error"`) {
				t.Fatalf("PATCH response lacks the standard error envelope: %s", response.Body.String())
			}
			if h.config.Server.RateLimit.Read.Requests != initialRequests || h.config.Server.RateLimit.Read.Window != initialWindow {
				t.Fatalf("failed PATCH changed rate limits: %+v", h.config.Server.RateLimit.Read)
			}
		})
	}
}

func TestSecuritySettingsPageRendersTheDocumentedKeys(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/settings", nil))
	if response.Code != http.StatusSeeOther {
		t.Fatalf("anonymous settings page status = %d", response.Code)
	}
	session := createAdmin(t, svc, setupToken)
	request := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/settings", nil)
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response = httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	body := response.Body.String()
	for _, key := range []string{"server.admin_path", "limit.read.requests", "limit.health.window", "limit.strict.requests", "limit.strict.window", "limit.auth_failures.requests", "limit.auth_failures.window", "limit.auth_failures.prefix_requests", "limit.auth_failures.global_requests", "limit.file_upload.requests", "limit.file_upload.window", "web.cors", "web.csp.enabled", "web.hsts.max_age_seconds", "security.account_lockout.soft_lock_duration", "security.ip_block.max_duration"} {
		if response.Code != http.StatusOK || !strings.Contains(body, `name="`+key+`"`) {
			t.Fatalf("settings page missing %q: status %d body %s", key, response.Code, body)
		}
	}
	if !strings.Contains(body, `<form method="post"`) || !strings.Contains(body, `action="`+h.config.AdminBasePath()+`/security/settings"`) {
		t.Fatal("settings page does not provide a server-handled form")
	}
}

func TestSecuritySettingsPagePostsDottedFields(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	lock := h.config.Server.Security.AccountLockout
	values := url.Values{
		"server.admin_path":   {h.config.Server.AdminPath},
		"limit.read.requests": {"240"}, "limit.read.window": {"60"},
		"limit.write.requests": {"10"}, "limit.write.window": {"60"},
		"limit.health.requests": {"120"}, "limit.health.window": {"60"}, "limit.global_burst": {"240"},
		"limit.strict.requests": {"12"}, "limit.strict.window": {"600"},
		"limit.auth_failures.requests": {"7"}, "limit.auth_failures.window": {"1200"}, "limit.auth_failures.prefix_requests": {"22"}, "limit.auth_failures.global_requests": {"900"},
		"limit.file_upload.requests": {"15"}, "limit.file_upload.window": {"7200"},
	"web.cors": {h.config.Web.CORS}, "web.csp.enabled": {"false"}, "web.hsts.enabled": {"false"}, "web.hsts.max_age_seconds": {"63072000"},
		"security.account_lockout.soft_lock_attempts": {strconv.Itoa(lock.SoftLockAttempts)}, "security.account_lockout.soft_lock_window": {"900"}, "security.account_lockout.soft_lock_duration": {"900"},
		"security.account_lockout.hard_lock_attempts": {strconv.Itoa(lock.HardLockAttempts)}, "security.account_lockout.hard_lock_window": {"3600"}, "security.account_lockout.hard_lock_duration": {"3600"},
		"security.account_lockout.permanent_lock_attempts": {strconv.Itoa(lock.PermanentLockAttempts)}, "security.account_lockout.permanent_lock_window": {"86400"},
		"security.ip_block.enabled": {"false"}, "security.ip_block.escalation": {"true"},
		"security.ip_block.first_duration": {"3600"}, "security.ip_block.max_duration": {"604800"},
	}
	request := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/security/settings", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	response := httptest.NewRecorder()
	h.Web().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || h.config.Server.RateLimit.Read.Requests != 240 || h.config.Limit.Strict.Requests != 12 || h.config.Limit.Strict.Window != 600 || h.config.Limit.AuthFailures.Requests != 7 || h.config.Limit.AuthFailures.Window != 1200 || h.config.Limit.AuthFailures.PrefixRequests != 22 || h.config.Limit.AuthFailures.GlobalRequests != 900 || h.config.Limit.FileUpload.Requests != 15 || h.config.Limit.FileUpload.Window != 7200 || h.config.Web.CSP.Enabled || h.config.Web.HSTS.Enabled || h.config.Server.Security.IPBlock.Enabled {
		t.Fatalf("POST settings = %d, requests=%d, CSP=%v HSTS=%v IPBlock=%v location=%q body=%s", response.Code, h.config.Server.RateLimit.Read.Requests, h.config.Web.CSP.Enabled, h.config.Web.HSTS.Enabled, h.config.Server.Security.IPBlock.Enabled, response.Header().Get("Location"), response.Body.String())
	}
	invalidValues := values.Clone()
	invalidValues.Set("limit.read.window", "86401")
	invalidRequest := httptest.NewRequest(http.MethodPost, h.config.AdminBasePath()+"/security/settings", strings.NewReader(invalidValues.Encode()))
	invalidRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	invalidRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	invalidResponse := httptest.NewRecorder()
	h.Web().ServeHTTP(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusUnprocessableEntity || !strings.Contains(invalidResponse.Body.String(), `name="limit.read.window" aria-invalid="true" aria-describedby="limit-read-window-error"`) || !strings.Contains(invalidResponse.Body.String(), `id="limit-read-window-error" class="form-group-error" role="alert"`) {
		t.Fatalf("invalid window form response = %d, missing field-specific error: %s", invalidResponse.Code, invalidResponse.Body.String())
	}
}

func TestAdminPathChangesRebuildWebAndAPIRoutes(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	web := h.Web()
	apiToken, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = apiToken
	api := h.API(nil)
	h.config.Server.AdminPath = "secure-console"
	pageRequest := httptest.NewRequest(http.MethodGet, h.config.AdminBasePath()+"/security/settings", nil)
	pageRequest.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	pageResponse := httptest.NewRecorder()
	web.ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK {
		t.Fatalf("web route after admin path change = %d", pageResponse.Code)
	}
	apiRequest := httptest.NewRequest(http.MethodGet, h.config.APIBasePath()+h.config.AdminBasePath()+"/security/settings", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+apiToken)
	apiResponse := httptest.NewRecorder()
	api.ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"settings"`) {
		t.Fatalf("API route after admin path change = %d, body %s", apiResponse.Code, apiResponse.Body.String())
	}
}
