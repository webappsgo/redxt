package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/redxt/src/apierror"
	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/server/middleware"
)

func TestAPITokenCheckAllowsAgentScopeAndReturnsOwnerKind(t *testing.T) {
	h := &Handler{config: config.DefaultConfig()}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request.Header.Set("Authorization", "Bearer token-value")
	request = middleware.WithAuthInfo(request, middleware.AuthInfo{
		Kind: middleware.SubjectUser, TokenScope: "agent", TokenOwnerType: "user",
	})
	response := httptest.NewRecorder()
	h.apiMux().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("auth check status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var envelope apierror.Response
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	data, ok := envelope.Data.(map[string]any)
	if !ok || data["kind"] != "user" || data["scope"] != "agent" {
		t.Fatalf("auth check response data = %#v", envelope.Data)
	}
}

func TestAPITokenCheckRejectsBrowserSessionWithBearerHeader(t *testing.T) {
	h := &Handler{config: config.DefaultConfig()}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request.Header.Set("Authorization", "Bearer invalid-token")
	request = middleware.WithAuthInfo(request, middleware.AuthInfo{
		Kind: middleware.SubjectUser, SessionID: "session-id",
	})
	response := httptest.NewRecorder()
	h.apiMux().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("session-backed auth check status = %d, want 401", response.Code)
	}
}
