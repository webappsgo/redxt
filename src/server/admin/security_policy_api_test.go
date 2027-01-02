package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/security"
)

func TestSecurityPolicyAPIReadsReplacesAndResetsMarkdown(t *testing.T) {
	h, _, _ := newTestHandler(t, nil)
	token, err := security.GenerateToken(security.PrefixAdmin)
	if err != nil {
		t.Fatal(err)
	}
	h.config.Server.Token = token
	h.config.Server.ApplicationName = "Example App"
	h.config.Branding.Title = "Example App"
	h.fqdn = func() string { return "example.test" }
	var event string
	var variables []string
	var auditedBytes int
	h.audit = func(name, _ string, details map[string]any, success bool) {
		if !success {
			t.Fatalf("audit %q was unsuccessful", name)
		}
		event = name
		variables, _ = details["variables"].([]string)
		auditedBytes, _ = details["bytes"].(int)
	}
	api := jsonAPIForTest(h)
	path := h.config.APIBasePath() + h.config.AdminBasePath() + "/security/policy"
	call := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	readDefault := call(http.MethodGet, "")
	if readDefault.Code != http.StatusOK || !strings.Contains(readDefault.Body.String(), "Example App application served at example.test") || !strings.Contains(readDefault.Body.String(), `"is_default": true`) {
		t.Fatalf("GET default policy = %d: %s", readDefault.Code, readDefault.Body.String())
	}
	head := call(http.MethodHead, "")
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD default policy = %d with %d bytes", head.Code, head.Body.Len())
	}
	textRequest := func(method string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "text/plain")
		response := httptest.NewRecorder()
		api.ServeHTTP(response, req)
		return response
	}
	textGet := textRequest(http.MethodGet)
	textHead := textRequest(http.MethodHead)
	if textGet.Code != http.StatusOK || textHead.Code != textGet.Code || textHead.Body.Len() != 0 || textHead.Header().Get("Content-Type") != textGet.Header().Get("Content-Type") {
		t.Fatalf("text HEAD mismatch: GET=%d %q HEAD=%d %q (%d bytes)", textGet.Code, textGet.Header().Get("Content-Type"), textHead.Code, textHead.Header().Get("Content-Type"), textHead.Body.Len())
	}
	updated := call(http.MethodPut, `{"policy":"# Scope\n{app_name} at {fqdn}"}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), "Example App at example.test") || !strings.Contains(updated.Body.String(), `"is_default": false`) {
		t.Fatalf("PUT policy = %d: %s", updated.Code, updated.Body.String())
	}
	if event != "config.updated" || len(variables) != 1 || variables[0] != "web.security_txt.policy" || auditedBytes != len("# Scope\n{app_name} at {fqdn}") {
		t.Fatalf("policy audit = %q %v %d", event, variables, auditedBytes)
	}
	unknown := call(http.MethodPut, `{"policy":"safe","extra":true}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown policy field = %d: %s", unknown.Code, unknown.Body.String())
	}
	tooLarge := call(http.MethodPut, `{"policy":"`+strings.Repeat("x", 65537)+`"}`)
	if tooLarge.Code != http.StatusUnprocessableEntity {
		t.Fatalf("oversized policy = %d: %s", tooLarge.Code, tooLarge.Body.String())
	}
	reset := call(http.MethodDelete, "")
	if reset.Code != http.StatusOK || !strings.Contains(reset.Body.String(), `"is_default": true`) || h.config.Web.Security.Policy != "" {
		t.Fatalf("DELETE policy = %d config=%q: %s", reset.Code, h.config.Web.Security.Policy, reset.Body.String())
	}
}

func TestSecurityPolicyPageCanResetTheSavedMarkdown(t *testing.T) {
	h, svc, setupToken := newTestHandler(t, nil)
	session := createAdmin(t, svc, setupToken)
	h.config.Web.Security.Policy = "operator policy"
	h.fqdn = func() string { return "example.test" }
	var auditEvent string
	h.audit = func(name, _ string, _ map[string]any, success bool) {
		if success {
			auditEvent = name
		}
	}
	base := h.config.AdminBasePath()
	web := h.Web()
	page := httptest.NewRequest(http.MethodGet, base+"/security/policy", nil)
	page.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	pageResponse := httptest.NewRecorder()
	web.ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "operator policy") || !strings.Contains(pageResponse.Body.String(), `action="`+base+`/security/policy/reset"`) {
		t.Fatalf("GET policy page = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	reset := httptest.NewRequest(http.MethodPost, base+"/security/policy/reset", nil)
	reset.AddCookie(&http.Cookie{Name: SessionCookieName(h.config), Value: session})
	resetResponse := httptest.NewRecorder()
	web.ServeHTTP(resetResponse, reset)
	if resetResponse.Code != http.StatusSeeOther || h.config.Web.Security.Policy != "" || auditEvent != "config.updated" {
		t.Fatalf("POST reset = %d policy=%q audit=%q", resetResponse.Code, h.config.Web.Security.Policy, auditEvent)
	}
}
