package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

type methodAwareVerifier struct {
	tokenCalls           int
	readOnlyTokenCalls   int
	sessionCalls         int
	readOnlySessionCalls int
	mustChange           bool
}

func (v *methodAwareVerifier) info(subject string) AuthInfo {
	return AuthInfo{Subject: subject, MustChangePassword: v.mustChange}
}

func (v *methodAwareVerifier) VerifyToken(context.Context, string, string) (AuthInfo, bool) {
	v.tokenCalls++
	return v.info("token"), true
}

func (v *methodAwareVerifier) VerifySession(context.Context, string, string) (AuthInfo, bool) {
	v.sessionCalls++
	return v.info("session"), true
}

func (v *methodAwareVerifier) VerifyTokenReadOnly(context.Context, string, string) (AuthInfo, bool) {
	v.readOnlyTokenCalls++
	return v.info("token"), true
}

func (v *methodAwareVerifier) VerifySessionReadOnly(context.Context, string, string) (AuthInfo, bool) {
	v.readOnlySessionCalls++
	return v.info("session"), true
}

func TestAuthRestrictsAccountsRequiringPasswordChange(t *testing.T) {
	for _, test := range []struct {
		name, method, path, credential string
		wantStatus                     int
		wantLocation                   string
	}{
		{name: "web routes redirect", method: http.MethodGet, path: "/users", credential: "session", wantStatus: http.StatusSeeOther, wantLocation: "/server/auth/password/change-required"},
		{name: "old password route is blocked", method: http.MethodPost, path: "/api/v1/users/security/password", credential: "token", wantStatus: http.StatusForbidden},
		{name: "api routes are blocked", method: http.MethodGet, path: "/api/v1/users/me", credential: "token", wantStatus: http.StatusForbidden},
		{name: "web form is allowed", method: http.MethodGet, path: "/server/auth/password/change-required", credential: "session", wantStatus: http.StatusNoContent},
		{name: "api change is allowed", method: http.MethodPost, path: "/api/v1/server/auth/password/change-required", credential: "token", wantStatus: http.StatusNoContent},
		{name: "logout is allowed", method: http.MethodPost, path: "/server/auth/logout", credential: "session", wantStatus: http.StatusNoContent},
	} {
		t.Run(test.name, func(t *testing.T) {
			verifier := &methodAwareVerifier{mustChange: true}
			handler := Auth(AuthOptions{Verifier: verifier, SessionCookieNames: []string{"session"}, IsPublicPath: func(string) bool { return false }})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequest(test.method, test.path, nil)
			if test.credential == "session" {
				req.AddCookie(&http.Cookie{Name: "session", Value: "session-token"})
			} else {
				req.Header.Set("Authorization", "Bearer api-token")
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body %q", response.Code, test.wantStatus, response.Body.String())
			}
			if got := response.Header().Get("Location"); got != test.wantLocation {
				t.Fatalf("Location = %q, want %q", got, test.wantLocation)
			}
		})
	}
}

func TestAuthUsesReadOnlyVerifierForSafeAndNonGetSessionRequests(t *testing.T) {
	for _, test := range []struct {
		method          string
		credential      string
		wantToken       int
		wantReadToken   int
		wantSession     int
		wantReadSession int
	}{
		{method: http.MethodGet, credential: "token", wantReadToken: 1},
		{method: http.MethodHead, credential: "token", wantReadToken: 1},
		{method: http.MethodOptions, credential: "token", wantReadToken: 1},
		{method: http.MethodPost, credential: "token", wantToken: 1},
		{method: http.MethodGet, credential: "session", wantSession: 1},
		{method: http.MethodHead, credential: "session", wantReadSession: 1},
		{method: http.MethodPost, credential: "session", wantReadSession: 1},
	} {
		t.Run(test.method+"/"+test.credential, func(t *testing.T) {
			verifier := &methodAwareVerifier{}
			middleware := Auth(AuthOptions{
				Verifier: verifier, SessionCookieNames: []string{"session"},
				IsPublicPath: func(string) bool { return false },
			})
			handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, ok := AuthFromContext(r.Context()); !ok {
					t.Error("verified credential missing from request context")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequest(test.method, "/resource", nil)
			if test.credential == "token" {
				req.Header.Set("Authorization", "Bearer secret-token")
			} else {
				req.AddCookie(&http.Cookie{Name: "session", Value: "session-token"})
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != http.StatusNoContent {
				t.Fatalf("status = %d; want %d", response.Code, http.StatusNoContent)
			}
			if verifier.tokenCalls != test.wantToken || verifier.readOnlyTokenCalls != test.wantReadToken || verifier.sessionCalls != test.wantSession || verifier.readOnlySessionCalls != test.wantReadSession {
				t.Fatalf("verifier calls = token:%d read-token:%d session:%d read-session:%d; want %d:%d:%d:%d",
					verifier.tokenCalls, verifier.readOnlyTokenCalls, verifier.sessionCalls, verifier.readOnlySessionCalls,
					test.wantToken, test.wantReadToken, test.wantSession, test.wantReadSession)
			}
		})
	}
}

func TestAuthCanUsePreverifiedInternalTransportIdentity(t *testing.T) {
	info := AuthInfo{Subject: "user-7", Source: "mcp", TokenScope: "read", TokenOwnerType: "user"}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	request = WithAuthInfo(request, info)
	response := httptest.NewRecorder()
	Auth(AuthOptions{AllowContextIdentity: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := AuthFromContext(r.Context())
		if !ok || got.Subject != info.Subject || got.Source != info.Source || got.TokenScope != info.TokenScope || got.TokenOwnerType != info.TokenOwnerType {
			t.Errorf("preverified identity = %+v, %t; want %+v", got, ok, info)
		}
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d; want %d", response.Code, http.StatusNoContent)
	}
}
