package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	redxtserver "github.com/webappsgo/redxt/src/server"
	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/server/model"
	"github.com/webappsgo/redxt/src/service"
)

func TestDDNSClearValueUsesProjectBooleanValues(t *testing.T) {
	for _, test := range []struct {
		value string
		want  bool
	}{
		{value: "1", want: true},
		{value: "yes", want: true},
		{value: "enable", want: true},
		{value: "0", want: false},
		{value: "no", want: false},
		{value: "never", want: false},
	} {
		got, err := ddnsClearValue(test.value)
		if err != nil || got != test.want {
			t.Errorf("ddnsClearValue(%q) = %v, %v; want %v, nil", test.value, got, err, test.want)
		}
	}
	if _, err := ddnsClearValue("invalid"); err == nil {
		t.Fatal("invalid clear boolean must return an error")
	}
}

func TestDDNSProviderCompatibilityRoutesUseHostScopedCredential(t *testing.T) {
	ts := newTestServer(t)
	routeRegistry := redxtserver.NewRouteRegistry(nil, nil)
	ts.handler.SetRouteRegistry(routeRegistry)
	ddnsMux := ts.handler.CustomDomainDDNSHandler(nil)
	for _, expected := range []string{
		"GET /update", "GET /nic/update", "GET /update.php", "POST /register", "POST /update",
	} {
		var found bool
		for _, route := range routeRegistry.Routes() {
			pattern := route.Path
			if route.Method != "" {
				pattern = route.Method + " " + route.Path
			}
			if pattern == expected {
				found = true
				if route.Kind != "api" || route.Class != "standard" {
					t.Errorf("DDNS route %s = kind %q class %q, want api/standard", expected, route.Kind, route.Class)
				}
				break
			}
		}
		if !found {
			t.Errorf("DDNS compatibility route %s is absent from the shared registry", expected)
		}
	}
	ctx := context.Background()
	owner, err := ts.svc.Register(ctx, service.RegisterInput{
		Username: "ddnscompatuser", Email: "ddnscompatuser@example.test", Password: "Correct-Horse9-Battery",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	org, err := ts.svc.CreateOrg(ctx, owner.ID, service.CreateOrgInput{Slug: "ddnscompatorg", Name: "DDNS compatibility"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	zone, err := ts.svc.CreateZone(ctx, org.ID, owner.ID, service.ZoneInput{Name: "compat.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = ts.svc.Store().VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	ts.handler.config.Server.Features.DDNS.ParentZones = []string{"compat.example.test"}
	created, err := ts.svc.CreateDDNSHost(ctx, org.ID, owner.ID, service.CreateDDNSHostInput{Hostname: "node.compat.example.test"})
	if err != nil {
		t.Fatalf("CreateDDNSHost: %v", err)
	}
	for _, path := range []string{"/update", "/nic/update", "/update.php"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		ts.mux.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("main application route %s = %d, want 404", path, response.Code)
		}
	}

	duckQuery := url.Values{"domains": {"node"}, "token": {created.Credential}, "ip": {"192.0.2.61"}}
	duck := httptest.NewRequest(http.MethodGet, "/update?"+duckQuery.Encode(), nil)
	duckResponse := httptest.NewRecorder()
	ddnsMux.ServeHTTP(duckResponse, duck)
	if duckResponse.Code != http.StatusOK || strings.TrimSpace(duckResponse.Body.String()) != "OK" {
		t.Fatalf("DuckDNS compatibility response = %d %q", duckResponse.Code, duckResponse.Body.String())
	}
	if duckResponse.Header().Get("Cache-Control") != "no-store" || strings.Contains(duckResponse.Body.String(), created.Credential) {
		t.Fatal("DuckDNS response was cacheable or disclosed its credential")
	}

	dynQuery := url.Values{"hostname": {"node"}, "myip": {"192.0.2.61"}}
	dyn := httptest.NewRequest(http.MethodGet, "/nic/update?"+dynQuery.Encode(), nil)
	dyn.SetBasicAuth("node", created.Credential)
	dynResponse := httptest.NewRecorder()
	ddnsMux.ServeHTTP(dynResponse, dyn)
	if dynResponse.Code != http.StatusOK || strings.TrimSpace(dynResponse.Body.String()) != "nochg 192.0.2.61" {
		t.Fatalf("DynDNS2 compatibility response = %d %q", dynResponse.Code, dynResponse.Body.String())
	}

	freeQuery := url.Values{"hostname": {"node"}, "token": {created.Credential}, "address": {"192.0.2.62"}}
	free := httptest.NewRequest(http.MethodGet, "/update.php?"+freeQuery.Encode(), nil)
	freeResponse := httptest.NewRecorder()
	ddnsMux.ServeHTTP(freeResponse, free)
	if freeResponse.Code != http.StatusOK || strings.TrimSpace(freeResponse.Body.String()) != "Updated" {
		t.Fatalf("FreeDNS compatibility response = %d %q", freeResponse.Code, freeResponse.Body.String())
	}

	updates, err := ts.svc.DDNSHost(ctx, org.ID, owner.ID, created.Host.ID)
	if err != nil || len(updates.Updates) != 3 {
		t.Fatalf("compatibility update history = %#v, %v; want three entries", updates.Updates, err)
	}
	protocols := map[string]bool{}
	for _, update := range updates.Updates {
		protocols[update.Protocol] = true
	}
	for _, protocol := range []string{"duckdns", "dyndns2", "freedns"} {
		if !protocols[protocol] {
			t.Errorf("update history missing protocol %q", protocol)
		}
	}
}

func TestDDNSPurposeCustomDomainDispatchesOnlyDDNSRoutes(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	owner, err := ts.svc.Register(ctx, service.RegisterInput{
		Username: "ddnscustomuser", Email: "ddnscustomuser@example.test", Password: "Correct-Horse9-Battery",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	org, err := ts.svc.CreateOrg(ctx, owner.ID, service.CreateOrgInput{Slug: "ddnscustomorg", Name: "DDNS custom domain"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	zone, err := ts.svc.CreateZone(ctx, org.ID, owner.ID, service.ZoneInput{Name: "compat.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = ts.svc.Store().VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	ts.handler.config.Server.Features.DDNS.ParentZones = []string{"compat.example.test"}
	created, err := ts.svc.CreateDDNSHost(ctx, org.ID, owner.ID, service.CreateDDNSHostInput{Hostname: "node.compat.example.test"})
	if err != nil {
		t.Fatalf("CreateDDNSHost: %v", err)
	}
	domain := model.Domain{
		ID: 19, OwnerType: "org", OwnerID: org.ID, OrgID: org.ID,
		Name: "updates.example.test", Purpose: model.PurposeDDNS,
		VerificationStatus: model.VerificationVerified, Status: model.DomainActive,
		SSLEnabled: true, SSLStatus: model.SSLIssued, SSLExpiresAt: time.Now().UTC().Add(time.Hour),
		SSLCertPEM: "encrypted-cert", SSLKeyPEM: "encrypted-key",
	}
	wrapped := middleware.CustomDomain(middleware.CustomDomainOptions{
		MainDomains: []string{"example.test"},
		PurposeHandlers: map[string]http.Handler{
			model.PurposeDDNS: ts.handler.CustomDomainDDNSHandler(nil),
		},
		Resolve: func(_ context.Context, host string) (model.Domain, bool, error) {
			return domain, host == domain.Name, nil
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("DDNS-purpose request escaped to the application router")
		w.WriteHeader(http.StatusOK)
	}))
	query := url.Values{"domains": {"node"}, "token": {created.Credential}, "ip": {"192.0.2.72"}}
	request := httptest.NewRequest(http.MethodGet, "/update?"+query.Encode(), nil)
	request.Host = domain.Name
	response := httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != "OK" {
		t.Fatalf("custom-domain DuckDNS response = %d %q", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "https://"+domain.Name+"/server/about", nil)
	response = httptest.NewRecorder()
	wrapped.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unrelated custom-domain route status = %d, want %d", response.Code, http.StatusNotFound)
	}
}
