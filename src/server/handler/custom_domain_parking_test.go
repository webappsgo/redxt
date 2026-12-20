package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
)

func TestCustomDomainParkingHandlerServesLocalizedReadOnlyPage(t *testing.T) {
	ts := newTestServer(t)
	domain := model.Domain{
		ID: 12, OwnerType: "org", OwnerID: 5, OrgID: 5, Name: "parked.example.test",
		Purpose: model.PurposeParking, VerificationStatus: model.VerificationVerified,
		Status: model.DomainActive,
	}
	wrapped := middleware.CustomDomain(middleware.CustomDomainOptions{
		PurposeHandlers: map[string]http.Handler{model.PurposeParking: ts.handler.CustomDomainParkingHandler()},
		Resolve: func(_ context.Context, host string) (model.Domain, bool, error) {
			return domain, host == domain.Name, nil
		},
	})(http.NotFoundHandler())

	request := httptest.NewRequest(http.MethodGet, "https://parked.example.test/?lang=de", nil)
	response := httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Diese Domain ist geparkt") ||
		!strings.Contains(response.Body.String(), "parked.example.test") || !strings.Contains(response.Body.String(), `lang="de"`) ||
		!strings.Contains(response.Body.String(), `<main id="main-content"`) || !strings.Contains(response.Body.String(), `<footer class="site-footer"`) {
		t.Fatalf("localized parking response = %d %q", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("parking response security headers = %v", response.Header())
	}

	head := httptest.NewRecorder()
	wrapped.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "https://parked.example.test/", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Set-Cookie") != "" {
		t.Fatalf("HEAD parking response = %d with %d body bytes and Set-Cookie %q", head.Code, head.Body.Len(), head.Header().Get("Set-Cookie"))
	}

	post := httptest.NewRecorder()
	wrapped.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "https://parked.example.test/", nil))
	if post.Code != http.StatusMethodNotAllowed || post.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST parking response = %d, Allow %q", post.Code, post.Header().Get("Allow"))
	}
}
