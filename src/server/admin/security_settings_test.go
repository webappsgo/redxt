package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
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
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="min_length"`) || !strings.Contains(response.Body.String(), `name="permanent_lock_attempts"`) {
		t.Fatalf("authorized security settings response = %d, body %s", response.Code, response.Body.String())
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
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"min_length": 8`) || !strings.Contains(read.Body.String(), `"soft_lock_window": "15m0s"`) {
		t.Fatalf("GET security auth = %d, body %s", read.Code, read.Body.String())
	}
	patch := `{"password":{"min_length":14,"require_uppercase":true},"account_lockout":{"soft_lock_attempts":6,"hard_lock_attempts":11,"permanent_lock_attempts":16,"soft_lock_window":"20m","soft_lock_duration":"20m"}}`
	updated := request(http.MethodPatch, patch)
	if updated.Code != http.StatusOK || h.config.Server.Security.Password.MinLength != 14 || !h.config.Server.Security.Password.RequireUppercase || h.config.Server.Security.AccountLockout.SoftLockAttempts != 6 || event != "security.auth.settings_updated" {
		t.Fatalf("PATCH security auth = %d, password=%+v lockout=%+v audit=%q body=%s", updated.Code, h.config.Server.Security.Password, h.config.Server.Security.AccountLockout, event, updated.Body.String())
	}
	invalid := request(http.MethodPatch, `{"password":{"min_length":7}}`)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid policy status = %d, body %s", invalid.Code, invalid.Body.String())
	}
	unknown := request(http.MethodPatch, `{"password":{"unknown":true}}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d, body %s", unknown.Code, unknown.Body.String())
	}
}
