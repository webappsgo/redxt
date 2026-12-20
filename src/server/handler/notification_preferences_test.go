package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestUserNotificationPreferencesPageAndCSRFForm(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "notifysettings")
	page := ts.do(t, http.MethodGet, "/users/settings/notifications", nil, session)
	if page.Code != http.StatusOK {
		t.Fatalf("preferences page = %d: %s", page.Code, page.Body.String())
	}
	for _, want := range []string{
		"Notification preferences", "Password changed", "API token created", "Profile updated",
		`name="webui.profile_updated"`, `name="csrf_token"`,
	} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("preferences page does not contain %q", want)
		}
	}
	if strings.Contains(page.Body.String(), `name="webui.password_changed"`) || strings.Contains(page.Body.String(), "Web Push") {
		t.Fatal("required or unavailable notification preference control was rendered")
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if len(csrf) != 2 {
		t.Fatal("preferences form has no CSRF token")
	}
	var csrfCookie *http.Cookie
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == middleware.DefaultCSRFCookie {
			csrfCookie = cookie
		}
	}
	if csrfCookie == nil || csrfCookie.Value != csrf[1] {
		t.Fatal("preferences form token does not match its CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf[1]}, "webui.api_token_created": {"true"}}
	saved := ts.do(t, http.MethodPost, "/users/settings/notifications", form, session, csrfCookie)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/users/settings/notifications" {
		t.Fatalf("save preferences = %d location %q: %s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	updated := ts.do(t, http.MethodGet, "/users/settings/notifications", nil, session)
	if !strings.Contains(updated.Body.String(), `name="webui.api_token_created" value="true" checked`) {
		t.Fatal("saved optional WebUI choice was not rendered as enabled")
	}
}

func TestUserNotificationPreferencesAPIPartialUpdatesAndValidation(t *testing.T) {
	ts := newTestServer(t)
	session := ts.account(t, "notifysettingsapi")
	get := notificationPreferencesAPIRequest(ts, session, http.MethodGet, "")
	var result struct {
		Data struct {
			WebUI map[string]bool `json:"webui"`
			Email map[string]bool `json:"email"`
		} `json:"data"`
	}
	if get.Code != http.StatusOK || json.Unmarshal(get.Body.Bytes(), &result) != nil || !result.Data.WebUI["password_changed"] || !result.Data.Email["password_changed"] {
		t.Fatalf("read preferences = %d: %s", get.Code, get.Body.String())
	}
	updated := notificationPreferencesAPIRequest(ts, session, http.MethodPatch, `{"webui":{"profile_updated":false}}`)
	if updated.Code != http.StatusOK || json.Unmarshal(updated.Body.Bytes(), &result) != nil || result.Data.WebUI["profile_updated"] || !result.Data.WebUI["password_changed"] {
		t.Fatalf("partial update = %d: %s", updated.Code, updated.Body.String())
	}
	unknown := notificationPreferencesAPIRequest(ts, session, http.MethodPatch, `{"webui":{"mentions":true}}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown event status = %d, want 400: %s", unknown.Code, unknown.Body.String())
	}
	locked := notificationPreferencesAPIRequest(ts, session, http.MethodPatch, `{"webui":{"password_changed":false}}`)
	if locked.Code != http.StatusUnprocessableEntity {
		t.Fatalf("required security event status = %d, want 422: %s", locked.Code, locked.Body.String())
	}
	email := notificationPreferencesAPIRequest(ts, session, http.MethodPatch, `{"email":{"profile_updated":false}}`)
	if email.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unsupported email channel status = %d, want 422: %s", email.Code, email.Body.String())
	}
	null := notificationPreferencesAPIRequest(ts, session, http.MethodPatch, `{"webui":{"profile_updated":null}}`)
	if null.Code != http.StatusUnprocessableEntity {
		t.Fatalf("null choice status = %d, want 422: %s", null.Code, null.Body.String())
	}
}

func notificationPreferencesAPIRequest(ts *testServer, session *http.Cookie, method, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, ts.base+"/users/notifications/preferences", strings.NewReader(body))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(session)
	rec := httptest.NewRecorder()
	ts.mux.ServeHTTP(rec, req)
	return rec
}
