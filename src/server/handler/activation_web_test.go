package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestUserActivationPageJSONMatchesItsAPI(t *testing.T) {
	ts := newTestServer(t)
	issued, err := ts.svc.CreateUserForAdminActivation(context.Background(), "json-activation", "json@example.test", "user")
	if err != nil {
		t.Fatal(err)
	}
	path := "/server/auth/activate/" + issued.Token
	pageRequest := httptest.NewRequest(http.MethodGet, path, nil)
	pageRequest.Header.Set("Accept", "application/json")
	page := httptest.NewRecorder()
	ts.mux.ServeHTTP(page, pageRequest)

	apiRequest := httptest.NewRequest(http.MethodGet, ts.base+path, nil)
	apiRequest.Header.Set("Accept", "application/json")
	api := httptest.NewRecorder()
	ts.mux.ServeHTTP(api, apiRequest)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("activation page JSON = %d %q, API = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}

	pageActivation, err := ts.svc.CreateUserForAdminActivation(context.Background(), "json-page-activation", "json-page@example.test", "user")
	if err != nil {
		t.Fatal(err)
	}
	apiActivation, err := ts.svc.CreateUserForAdminActivation(context.Background(), "json-api-activation", "json-api@example.test", "user")
	if err != nil {
		t.Fatal(err)
	}
	page = ts.doJSON(t, http.MethodPost, "/server/auth/activate/"+pageActivation.Token, `{"password":"CorrectHorse42!"}`)
	api = ts.doJSON(t, http.MethodPost, ts.base+"/server/auth/activate/"+apiActivation.Token, `{"password":"CorrectHorse42!"}`)
	if page.Code != api.Code || page.Body.String() != api.Body.String() {
		t.Fatalf("activation page JSON POST = %d %q, API = %d %q", page.Code, page.Body.String(), api.Code, api.Body.String())
	}
}

func TestUserActivationWebFlowRendersWithoutJavaScriptAndConsumesOnce(t *testing.T) {
	ts := newTestServer(t)
	issued, err := ts.svc.CreateUserForAdminActivation(context.Background(), "web-activation", "web@example.test", "user")
	if err != nil {
		t.Fatal(err)
	}
	path := "/server/auth/activate/" + issued.Token
	page := ts.do(t, http.MethodGet, path, nil)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || page.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("activation GET status=%d headers=%v", page.Code, page.Header())
	}
	for _, want := range []string{`<form method="post"`, `name="csrf_token"`, `name="password"`, `type="submit"`} {
		if !strings.Contains(page.Body.String(), want) {
			t.Errorf("activation form omits %q", want)
		}
	}
	var csrf *http.Cookie
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == middleware.DefaultCSRFCookie {
			csrf = cookie
			break
		}
	}
	if csrf == nil || csrf.Value == "" {
		t.Fatal("activation form did not issue the CSRF cookie")
	}
	completed := ts.do(t, http.MethodPost, path, url.Values{
		"csrf_token": {csrf.Value}, "password": {"CorrectHorse42!"},
	}, csrf)
	if completed.Code != http.StatusOK || !strings.Contains(completed.Body.String(), "Your account is ready") {
		t.Fatalf("activation POST status=%d body=%s", completed.Code, completed.Body.String())
	}
	if replay := ts.do(t, http.MethodPost, path, url.Values{
		"csrf_token": {csrf.Value}, "password": {"CorrectHorse42!"},
	}, csrf); replay.Code != http.StatusNotFound {
		t.Fatalf("activation replay status = %d, want 404", replay.Code)
	}
	if session := ts.login(t, "web-activation", "CorrectHorse42!"); session == nil {
		t.Fatal("activated user could not sign in")
	}
}

func TestUserActivationWebFlowHidesInvalidAndExpiredTokens(t *testing.T) {
	ts := newTestServer(t)
	issued, err := ts.svc.CreateUserForAdminActivation(context.Background(), "web-expired", "web-expired@example.test", "user")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.svc.Store().DB().ExecContext(context.Background(), `UPDATE user_activations SET expires_at = '2000-01-01 00:00:00' WHERE user_id = ?`, issued.User.ID); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"invalid-activation-token", issued.Token} {
		path := "/server/auth/activate/" + token
		if response := ts.do(t, http.MethodGet, path, nil); response.Code != http.StatusNotFound {
			t.Errorf("activation GET for invalid or expired token = %d, want 404", response.Code)
		}
		if response := ts.do(t, http.MethodPost, path, url.Values{"password": {"CorrectHorse42!"}}); response.Code != http.StatusNotFound {
			t.Errorf("activation POST for invalid or expired token = %d, want 404", response.Code)
		}
	}
}
