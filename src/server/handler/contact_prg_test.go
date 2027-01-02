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

	"github.com/webappsgo/redxt/src/security"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestContactCompletionRendersConfiguredSuccessMessage(t *testing.T) {
	ts := newTestServer(t)
	h := ts.handler
	cfg := h.config
	cfg.Server.Pages.Contact.Enabled = true
	cfg.Server.Pages.Contact.SuccessMessage = "Configured contact receipt."
	cfg.Server.Contact.General.Email = "general@example.test"
	cfg.Server.Pages.Contact.Antispam.MinFillSeconds = 0
	cfg.Server.Pages.Contact.Antispam.ReviewMinSeconds = 0
	h.securityID = func(context.Context, string, time.Time) (string, int64, bool, error) {
		return "", 0, false, nil
	}
	macCalls := 0
	captchaCalls := 0
	deliveries := 0
	var deliveredType, deliveredTo, deliveredSubject, deliveredBody, deliveredReplyTo string
	h.SetContactProviders(nil, nil, func(context.Context, string, string) (string, bool, error) {
		macCalls++
		return "signature", true, nil
	}, func(context.Context) (string, string, error) {
		captchaCalls++
		return "captcha-id", "question", nil
	},
		func(context.Context, string, string) (bool, error) { return true, nil },
		func(_ context.Context, kind, to, subject, body, replyTo string) error {
			deliveries++
			deliveredType, deliveredTo, deliveredSubject, deliveredBody, deliveredReplyTo = kind, to, subject, body, replyTo
			return nil
		}, nil, nil, nil)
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
	csrfHandler := middleware.CSRF(middleware.CSRFOptions{
		SelfOrigin: func(*http.Request) string { return "https://example.test" },
		Secrets:    func() []security.Secret { return middleware.CSRFSecrets(ts.serverDB, time.Now()) },
	})(h.SecurityWeb())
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
	if completed.Code != http.StatusOK || completed.Header().Get("Location") != "" || !strings.Contains(completed.Body.String(), "Configured contact receipt.") {
		t.Fatalf("honeypot completion response = %d, location %q: %s", completed.Code, completed.Header().Get("Location"), completed.Body.String())
	}
	if deliveries != 0 {
		t.Fatalf("honeypot completion delivered %d messages, want none", deliveries)
	}

	values.Set("step", "submit")
	values.Set("form_token", strconv.FormatInt(time.Now().UTC().Unix(), 10)+".fedcba9876543210fedcba9876543210.signature")
	values.Set("website", "")
	values.Del("review_token")
	values.Del("confirmed")
	review = post(values)
	if review.Code != http.StatusOK {
		t.Fatalf("accepted contact review status = %d: %s", review.Code, review.Body.String())
	}
	values.Set("step", "confirm")
	values.Set("form_token", field("form_token"))
	values.Set("review_token", field("review_token"))
	values.Set("csrf_token", field("csrf_token"))
	values.Set("confirmed", "on")
	completed = post(values)
	if completed.Code != http.StatusOK || completed.Header().Get("Location") != "" || !strings.Contains(completed.Body.String(), "Configured contact receipt.") {
		t.Fatalf("accepted completion response = %d, location %q: %s", completed.Code, completed.Header().Get("Location"), completed.Body.String())
	}
	if deliveries != 1 || deliveredType != "privacy" || deliveredTo == "" || deliveredSubject != "Privacy request" || !strings.Contains(deliveredBody, "Please review my request.") || deliveredReplyTo != "person@example.test" {
		t.Fatalf("contact delivery count=%d type=%q to=%q subject=%q body=%q reply-to=%q", deliveries, deliveredType, deliveredTo, deliveredSubject, deliveredBody, deliveredReplyTo)
	}
	for name, route := range map[string]http.Handler{
		"HTML contact receipt": h.SecurityWeb(),
		"API contact receipt":  h.API(),
	} {
		path := "/server/contact/received"
		if name == "API contact receipt" {
			path = cfg.APIBasePath() + path
		}
		response := httptest.NewRecorder()
		route.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusNotFound {
			t.Errorf("%s route status = %d, want 404", name, response.Code)
		}
	}
	reportURL := "/server/security/report-received?tracking_id=sec_0123456789abcdef&ack_sent=1"
	report := httptest.NewRecorder()
	h.SecurityWeb().ServeHTTP(report, httptest.NewRequest(http.MethodGet, reportURL, nil))
	if report.Code != http.StatusOK || !strings.Contains(report.Body.String(), "sec_0123456789abcdef") ||
		!strings.Contains(report.Body.String(), "A confirmation email is on its way.") {
		t.Fatalf("security report receipt response = %d: %s", report.Code, report.Body.String())
	}
}
