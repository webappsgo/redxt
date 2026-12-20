package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/server/model"
)

func TestCustomDomainMiddlewareResolvesAndScopesHosts(t *testing.T) {
	active := model.Domain{
		ID: 7, OwnerType: "org", OwnerID: 4, OrgID: 4,
		Name: "custom.example.test", Purpose: model.PurposeGateway,
		VerificationStatus: model.VerificationVerified, Status: model.DomainActive,
		SSLEnabled: true, SSLStatus: model.SSLIssued,
		SSLExpiresAt: time.Now().UTC().Add(time.Hour), SSLCertPEM: "encrypted-cert",
		VerificationToken: "private-token", SSLCredentials: "private-credentials",
		SSLKeyPEM: "private-key",
	}
	resolveCalls := 0
	var next http.Handler
	middleware := CustomDomain(CustomDomainOptions{
		MainDomains:       []string{"example.test", "cve.example.test"},
		ProtectedPrefixes: []string{"/server/administration", "/api/v4/server/administration"},
		Gateway: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r)
		}),
		Resolve: func(_ context.Context, host string) (model.Domain, bool, error) {
			resolveCalls++
			switch host {
			case active.Name:
				return active, true, nil
			case "pending.example.org":
				return model.Domain{Name: host, Status: model.DomainPending}, true, nil
			case "broken.example.org":
				return model.Domain{}, false, errors.New("private resolver detail")
			case "tls-pending.example.org":
				return model.Domain{Name: host, VerificationStatus: model.VerificationVerified,
					Status: model.DomainActive, SSLEnabled: true, SSLStatus: model.SSLPending}, true, nil
			default:
				return model.Domain{}, false, nil
			}
		},
	})

	called := 0
	next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		domain, ok := CustomDomainFromContext(r.Context())
		if canonicalRequestHost(r.Host) == "custom.example.test" {
			if !ok || domain.ID != active.ID || domain.OwnerID != active.OwnerID || domain.Purpose != model.PurposeGateway {
				t.Errorf("custom-domain context = (%+v, %t)", domain, ok)
			}
			if domain.VerificationToken != "" || domain.SSLCredentials != "" || domain.SSLKeyPEM != "" {
				t.Error("custom-domain context contains secret material")
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})

	cases := []struct {
		host       string
		path       string
		wantStatus int
		wantCalls  int
		wantBody   string
	}{
		{host: "cve.example.test", path: "/", wantStatus: http.StatusNoContent, wantCalls: 1},
		{host: "custom.example.test:443", path: "/data/inventory/key", wantStatus: http.StatusNoContent, wantCalls: 2},
		{host: "custom.example.test", path: "/", wantStatus: http.StatusNotFound, wantCalls: 2},
		{host: "custom.example.test", path: "/server/administration/users", wantStatus: http.StatusNotFound, wantCalls: 2},
		{host: "custom.example.test", path: "/api/v4/server/administration/users", wantStatus: http.StatusNotFound, wantCalls: 2},
		{host: "pending.example.org", path: "/", wantStatus: http.StatusServiceUnavailable, wantCalls: 2, wantBody: "pending"},
		{host: "tls-pending.example.org", path: "/", wantStatus: http.StatusServiceUnavailable, wantCalls: 2, wantBody: "required TLS certificate is unavailable"},
		{host: "unknown.example.org", path: "/", wantStatus: http.StatusNotFound, wantCalls: 2},
		{host: "broken.example.org", path: "/", wantStatus: http.StatusInternalServerError, wantCalls: 2},
		{host: "custom.example.test", path: "/api/v4/data/inventory/key", wantStatus: http.StatusNoContent, wantCalls: 3},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://"+tc.host+tc.path, nil)
			rec := httptest.NewRecorder()
			middleware(next).ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if called != tc.wantCalls {
				t.Fatalf("next handler calls = %d, want %d", called, tc.wantCalls)
			}
			if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("status body %q does not contain %q", rec.Body.String(), tc.wantBody)
			}
			if strings.Contains(rec.Body.String(), "private resolver detail") {
				t.Fatal("resolver error leaked to the response")
			}
		})
	}
	if resolveCalls != 9 {
		t.Fatalf("resolver calls = %d, want 9", resolveCalls)
	}
}

func TestLoopbackHostsBypassCustomDomainResolution(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		if !isMainDomainHost(host, nil) {
			t.Errorf("isMainDomainHost(%q) = false, want true", host)
		}
	}
	for _, host := range []string{"192.0.2.10", "unclaimed.example.test"} {
		if isMainDomainHost(host, nil) {
			t.Errorf("isMainDomainHost(%q) = true, want false", host)
		}
	}
}

func TestCustomDomainPurposeHandlerOwnsRequestRouting(t *testing.T) {
	active := model.Domain{
		ID: 9, OwnerType: "org", OwnerID: 3, OrgID: 3,
		Name: "ddns.example.test", Purpose: model.PurposeDDNS,
		VerificationStatus: model.VerificationVerified, Status: model.DomainActive,
		SSLStatus: model.SSLIssued, SSLExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	nextCalls := 0
	purposeCalls := 0
	wrapped := CustomDomain(CustomDomainOptions{
		PurposeHandlers: map[string]http.Handler{
			model.PurposeDDNS: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				purposeCalls++
				if r.URL.Path != "/update" {
					http.NotFound(w, r)
					return
				}
				domain, ok := CustomDomainFromContext(r.Context())
				if !ok || domain.ID != active.ID || domain.Purpose != model.PurposeDDNS {
					t.Errorf("custom-domain context = (%+v, %t)", domain, ok)
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		Resolve: func(_ context.Context, host string) (model.Domain, bool, error) {
			return active, host == active.Name, nil
		},
		MainDomains: []string{"example.test"},
	})
	handler := wrapped(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalls++
		w.WriteHeader(http.StatusOK)
	}))
	for _, test := range []struct {
		path        string
		wantStatus  int
		wantNext    int
		wantPurpose int
	}{
		{path: "/update", wantStatus: http.StatusNoContent, wantNext: 0, wantPurpose: 1},
		{path: "/server/about", wantStatus: http.StatusNotFound, wantNext: 0, wantPurpose: 2},
	} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "https://ddns.example.test"+test.path, nil)
		handler.ServeHTTP(recorder, request)
		if recorder.Code != test.wantStatus || nextCalls != test.wantNext || purposeCalls != test.wantPurpose {
			t.Fatalf("%s: status/calls = %d/%d/%d, want %d/%d/%d", test.path,
				recorder.Code, nextCalls, purposeCalls, test.wantStatus, test.wantNext, test.wantPurpose)
		}
	}
}

func TestCustomDomainUnregisteredPurposeDoesNotFallThrough(t *testing.T) {
	nextCalls := 0
	for _, purpose := range []string{model.PurposeRedirect, model.PurposeParking} {
		domain := model.Domain{
			ID: 10, OwnerType: "org", OwnerID: 3, OrgID: 3,
			Name: purpose + ".example.test", Purpose: purpose,
			VerificationStatus: model.VerificationVerified, Status: model.DomainActive,
		}
		middleware := CustomDomain(CustomDomainOptions{
			Resolve: func(_ context.Context, host string) (model.Domain, bool, error) {
				return domain, host == domain.Name, nil
			},
		})
		handler := middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			nextCalls++
			w.WriteHeader(http.StatusOK)
		}))
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "https://"+domain.Name+"/", nil)
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNotFound {
			t.Errorf("purpose %q status = %d, want %d", purpose, recorder.Code, http.StatusNotFound)
		}
	}
	if nextCalls != 0 {
		t.Fatalf("main application handler called %d times for unregistered purposes", nextCalls)
	}
}

func TestParkingCustomDomainsExposeOnlyReadOnlyPublicAssets(t *testing.T) {
	domain := model.Domain{
		ID: 11, OwnerType: "org", OwnerID: 3, OrgID: 3,
		Name: "parked.example.test", Purpose: model.PurposeParking,
		VerificationStatus: model.VerificationVerified, Status: model.DomainActive,
	}
	var forwarded []string
	handler := CustomDomain(CustomDomainOptions{
		Resolve: func(_ context.Context, host string) (model.Domain, bool, error) {
			return domain, host == domain.Name, nil
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = append(forwarded, r.Method+" "+r.URL.Path)
		identity, ok := CustomDomainFromContext(r.Context())
		if !ok || identity.ID != domain.ID || identity.Purpose != model.PurposeParking {
			t.Errorf("custom-domain asset identity = (%+v, %t)", identity, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	cases := []struct {
		method string
		path   string
		want   int
	}{
		{method: http.MethodGet, path: "/static/css/public.css", want: http.StatusNoContent},
		{method: http.MethodHead, path: "/manifest.json", want: http.StatusNoContent},
		{method: http.MethodGet, path: "/sw.js", want: http.StatusNoContent},
		{method: http.MethodPost, path: "/static/js/app.js", want: http.StatusNotFound},
		{method: http.MethodGet, path: "/api/v1/users", want: http.StatusNotFound},
	}
	for _, test := range cases {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(test.method, "https://"+domain.Name+test.path, nil)
		handler.ServeHTTP(recorder, request)
		if recorder.Code != test.want {
			t.Errorf("%s %s status = %d, want %d", test.method, test.path, recorder.Code, test.want)
		}
	}
	if got, want := strings.Join(forwarded, "|"), "GET /static/css/public.css|HEAD /manifest.json|GET /sw.js"; got != want {
		t.Fatalf("forwarded requests = %q, want %q", got, want)
	}
}
