package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestContactCompletionUsesPostRedirectGet(t *testing.T) {
	ts := newTestServer(t)
	h := ts.handler
	cfg := h.config
	cfg.Server.Pages.Contact.Enabled = true
	cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 0
	h.securityID = func(context.Context, string, time.Time) (string, int64, bool, error) {
		return "", 0, false, nil
	}
	macCalls := 0
	captchaCalls := 0
	h.SetContactProviders(nil, nil, func(context.Context, string, string) (string, bool, error) {
		macCalls++
		return "signature", true, nil
	}, func(context.Context) (string, string, error) {
		captchaCalls++
		return "captcha-id", "question", nil
	},
		func(context.Context, string, string) (bool, error) { return true, nil }, nil, nil, nil, nil)
	jsonRequest := httptest.NewRequest(http.MethodGet, "/server/contact?type=privacy", nil)
	jsonRequest.Header.Set("Accept", "application/json")
	jsonResponse := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(jsonResponse, jsonRequest)
	if jsonResponse.Code != http.StatusOK || !strings.Contains(jsonResponse.Body.String(), `"form_token"`) || !strings.Contains(jsonResponse.Body.String(), `"captcha_id": "captcha-id"`) {
		t.Fatalf("JSON contact form = %d: %s", jsonResponse.Code, jsonResponse.Body.String())
	}
	if macCalls != 1 || captchaCalls != 1 {
		t.Fatalf("JSON contact form issued MAC %d times and CAPTCHA %d times; want one issuance each", macCalls, captchaCalls)
	}
	csrfHandler := middleware.CSRF(middleware.CSRFOptions{Enabled: true})(h.SecurityWeb())
	initial := httptest.NewRecorder()
	initialRequest := httptest.NewRequest(http.MethodGet, "/server/contact?type=privacy", nil)
	csrfHandler.ServeHTTP(initial, initialRequest)
	if initial.Code != http.StatusOK {
		t.Fatalf("contact form status = %d: %s", initial.Code, initial.Body.String())
	}
	for _, want := range []string{`<h1 class="page-title">`, `class="section-card"`, `name="csrf_token" value="`} {
		if !strings.Contains(initial.Body.String(), want) {
			t.Errorf("contact form is missing page-shell markup %q", want)
		}
	}
	var csrfCookie *http.Cookie
	for _, cookie := range initial.Result().Cookies() {
		if cookie.Name == middleware.DefaultCSRFCookie {
			csrfCookie = cookie
		}
	}
	if csrfCookie == nil || csrfCookie.Value == "" || !strings.Contains(initial.Body.String(), `name="csrf_token" value="`+csrfCookie.Value+`"`) {
		t.Fatalf("contact form did not render a matching CSRF cookie and field: cookie=%v", csrfCookie)
	}
	missingToken := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader("step=submit"))
	missingToken.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	missingToken.AddCookie(csrfCookie)
	missingTokenResponse := httptest.NewRecorder()
	csrfHandler.ServeHTTP(missingTokenResponse, missingToken)
	if missingTokenResponse.Code != http.StatusForbidden {
		t.Fatalf("contact POST without a form token status = %d, want 403", missingTokenResponse.Code)
	}
	post := func(values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://example.test")
		req.AddCookie(csrfCookie)
		req.RemoteAddr = "192.0.2.10:12345"
		response := httptest.NewRecorder()
		csrfHandler.ServeHTTP(response, req)
		return response
	}
	issued := strconv.FormatInt(time.Now().UTC().Unix(), 10) + ".0123456789abcdef0123456789abcdef.signature"
	values := url.Values{
		"csrf_token": {csrfCookie.Value}, "type": {"privacy"}, "step": {"submit"}, "form_token": {issued},
		"captcha_id": {"captcha-id"}, "captcha_answer": {"answer"},
		"name": {"Example Person"}, "email": {"person@example.test"},
		"request_kind": {"access"}, "subject": {"Privacy request"}, "message": {"Please review my request."},
		"website": {"bot-filled"},
	}
	review := post(values)
	if review.Code != http.StatusOK {
		t.Fatalf("review step status = %d, want 200: %s", review.Code, review.Body.String())
	}
	for _, want := range []string{`<h1 class="page-title">`, `class="section-card"`, `name="csrf_token" value="` + csrfCookie.Value + `"`} {
		if !strings.Contains(review.Body.String(), want) {
			t.Errorf("contact review is missing page-shell or CSRF markup %q", want)
		}
	}
	field := func(name string) string {
		t.Helper()
		pattern := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]*)"`)
		match := pattern.FindStringSubmatch(review.Body.String())
		if len(match) != 2 {
			t.Fatalf("review response has no %s field: %s", name, review.Body.String())
		}
		return match[1]
	}
	values.Set("step", "confirm")
	values.Set("form_token", field("form_token"))
	values.Set("review_token", field("review_token"))
	values.Set("csrf_token", field("csrf_token"))
	values.Set("confirmed", "on")
	completed := post(values)
	if completed.Code != http.StatusSeeOther || completed.Header().Get("Location") != "/server/contact/received" {
		t.Fatalf("completion response = %d, location %q; want 303 to received page", completed.Code, completed.Header().Get("Location"))
	}
	get := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(get, httptest.NewRequest(http.MethodGet, completed.Header().Get("Location"), nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Message received") {
		t.Fatalf("received page response = %d: %s", get.Code, get.Body.String())
	}
	reportURL := "/server/security/report-received?tracking_id=sec_0123456789abcdef&ack_sent=1"
	report := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(report, httptest.NewRequest(http.MethodGet, reportURL, nil))
	if report.Code != http.StatusOK || !strings.Contains(report.Body.String(), "sec_0123456789abcdef") ||
		!strings.Contains(report.Body.String(), "A confirmation email is on its way.") {
		t.Fatalf("security report receipt response = %d: %s", report.Code, report.Body.String())
	}
}
