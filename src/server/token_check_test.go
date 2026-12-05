package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestTokenCheckRequiresBearerAndReturnsOnlyTokenKind(t *testing.T) {
	handler := NewTokenCheckHandler()
	unauthenticated := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", unauthenticated.Code)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request.Header.Set("Authorization", "Bearer secret-value")
	request = middleware.WithAuthInfo(request, middleware.AuthInfo{Kind: middleware.SubjectAdmin, TokenScope: "agent", TokenOwnerType: "admin"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var envelope apierror.Response
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	data, ok := envelope.Data.(map[string]any)
	if !ok || data["kind"] != "operator" || data["scope"] != "agent" {
		t.Fatalf("token check data = %#v, want operator agent scope", envelope.Data)
	}
	if strings.Contains(response.Body.String(), "secret-value") {
		t.Fatal("token check echoed the credential")
	}
}

func TestTokenCheckRejectsBrowserSessionWithBearerHeader(t *testing.T) {
	handler := NewTokenCheckHandler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request.Header.Set("Authorization", "Bearer invalid-token")
	request = middleware.WithAuthInfo(request, middleware.AuthInfo{Kind: middleware.SubjectUser, SessionID: "session-id"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("session-backed token check status = %d, want 401", response.Code)
	}
}
