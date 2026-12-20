package middleware

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLoginAttemptsCountsLimiterRejectionsBeforeReturning(t *testing.T) {
	var identifier string
	var outcome LoginAttemptOutcome
	handler := LoginAttempts(LoginAttemptOptions{
		Paths:    []string{"/api/v1/server/auth/login"},
		ClientIP: func(*http.Request) string { return "203.0.113.7" },
		Begin: func(_ context.Context, ip, value string) (func(LoginAttemptOutcome) error, error) {
			if ip != "203.0.113.7" {
				t.Fatalf("client IP = %q", ip)
			}
			identifier = value
			return func(got LoginAttemptOutcome) error { outcome = got; return nil }, nil
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "identifier=target-account&password=secret" {
			t.Fatalf("downstream request body = %q, err=%v", body, err)
		}
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader("identifier=target-account&password=secret"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusTooManyRequests || identifier != "target-account" || outcome != LoginAttemptFailed {
		t.Fatalf("result = status %d identifier %q outcome %d", response.Code, identifier, outcome)
	}
}

func TestLoginAttemptsHonorsHandlerOutcomeAndAllowlist(t *testing.T) {
	started := 0
	var outcome LoginAttemptOutcome
	stage := LoginAttempts(LoginAttemptOptions{
		Paths: []string{"/server/auth/login"},
		Begin: func(context.Context, string, string) (func(LoginAttemptOutcome) error, error) {
			started++
			return func(got LoginAttemptOutcome) error { outcome = got; return nil }, nil
		},
	})
	success := stage(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		MarkLoginAttempt(r, LoginAttemptSucceeded)
		w.WriteHeader(http.StatusSeeOther)
	}))
	req := httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("identifier=alice"))
	success.ServeHTTP(httptest.NewRecorder(), req)
	if started != 1 || outcome != LoginAttemptSucceeded {
		t.Fatalf("successful login tracked as starts=%d outcome=%d", started, outcome)
	}

	allowlisted := Allowlist(AllowlistOptions{
		Enabled: true, ClientIP: func(*http.Request) string { return "192.0.2.4" },
		Contains: func(ip string) bool { return ip == "192.0.2.4" },
	})
	trusted := Chain(allowlisted, stage)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	trusted.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/server/auth/login", nil))
	if started != 1 {
		t.Fatalf("allowlisted login began detection tracking %d times", started-1)
	}
}

func TestLoginAttemptsThrottleReturns429AndRecordsFailure(t *testing.T) {
	var outcome LoginAttemptOutcome
	called := false
	handler := LoginAttempts(LoginAttemptOptions{
		Paths: []string{"/server/auth/login"},
		Begin: func(context.Context, string, string) (func(LoginAttemptOutcome) error, error) {
			return func(got LoginAttemptOutcome) error { outcome = got; return nil }, nil
		},
		Throttle: func(context.Context, string) (time.Duration, error) { return time.Minute, nil },
		Limit:    50,
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/server/auth/login", strings.NewReader("identifier=alice")))
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "60" || outcome != LoginAttemptFailed || called {
		t.Fatalf("throttle result = status %d retry-after %q outcome %d downstream-called %v", response.Code, response.Header().Get("Retry-After"), outcome, called)
	}
}
