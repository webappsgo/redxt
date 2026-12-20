package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/service"
	"github.com/webappsgo/redxt/src/urlvars"
)

func TestNormalizeRDAPName(t *testing.T) {
	tests := []struct {
		name string
		want string
		ok   bool
	}{
		{name: "Example.COM.", want: "example.com.", ok: true},
		{name: "fóo.example", want: "xn--fo-5ja.example.", ok: true},
		{name: "", ok: false},
		{name: "bad/name.example", ok: false},
		{name: "-invalid.example", ok: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := normalizeRDAPName(test.name)
			if got != test.want || ok != test.ok {
				t.Fatalf("normalizeRDAPName(%q) = (%q, %v), want (%q, %v)", test.name, got, ok, test.want, test.ok)
			}
		})
	}
}

func TestRDAPPublishesOnlyVerifiedHostedZoneData(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	cookie := ts.account(t, "rdapowner")
	owner, _, err := ts.svc.ResolveSession(ctx, cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	access, err := ts.svc.AccessBySlug(ctx, "rdapowner", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	zone, err := ts.svc.CreateZone(ctx, access.Org.ID, owner.ID, service.ZoneInput{Name: "rdapexample.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.svc.Store().VerifyZone(ctx, access.Org.ID, zone.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.svc.CreateZoneRecord(ctx, access.Org.ID, owner.ID, zone.ID, service.RecordInput{
		Name: "@", Type: "NS", TTL: 300, RData: "ns1.rdapexample.test.",
	}); err != nil {
		t.Fatal(err)
	}
	urls := urlvars.New(urlvars.Options{Domain: "example.com", Hostname: "example.com"})
	routes := PublicDataHosts(ts.handler.config, urls, nil, ts.svc.Store())

	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://rdap.example.com"+path, nil)
		req.Host = "rdap.example.com"
		response := httptest.NewRecorder()
		if !routes(response, req) {
			t.Fatalf("RDAP route did not handle %s", path)
		}
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/rdap+json; charset=utf-8" {
			t.Fatalf("RDAP %s response = %d %q: %s", path, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
		return response
	}
	var domain map[string]any
	if err := json.Unmarshal(request("/rdap/domain/rdapexample.test").Body.Bytes(), &domain); err != nil {
		t.Fatal(err)
	}
	if domain["objectClassName"] != "domain" || domain["ldhName"] != "rdapexample.test" || domain["handle"] != "rdapexample.test" {
		t.Fatalf("RDAP domain object = %#v", domain)
	}
	if _, exists := domain["entities"]; exists {
		t.Fatalf("RDAP response fabricated registrant data: %#v", domain["entities"])
	}
	var nameserver map[string]any
	if err := json.Unmarshal(request("/rdap/nameserver/ns1.rdapexample.test").Body.Bytes(), &nameserver); err != nil {
		t.Fatal(err)
	}
	if nameserver["objectClassName"] != "nameserver" || nameserver["ldhName"] != "ns1.rdapexample.test" {
		t.Fatalf("RDAP nameserver object = %#v", nameserver)
	}
}

func TestRDAPVirtualHostReturnsProtocolErrorWhenStoreUnavailable(t *testing.T) {
	cfg := config.DefaultConfig()
	urls := urlvars.New(urlvars.Options{Domain: "example.com", Hostname: "example.com"})
	hostRoutes := PublicDataHosts(cfg, urls, nil)
	req := httptest.NewRequest(http.MethodGet, "https://rdap.example.com/rdap/domain/example.com", nil)
	req.Host = "rdap.example.com"
	response := httptest.NewRecorder()
	if !hostRoutes(response, req) {
		t.Fatal("RDAP host route was not handled")
	}
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Content-Type") != "application/rdap+json; charset=utf-8" {
		t.Fatalf("RDAP response = %d %q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	var body struct {
		Conformance []string `json:"rdapConformance"`
		Code        int      `json:"errorCode"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != http.StatusServiceUnavailable || len(body.Conformance) != 1 || body.Conformance[0] != "rdap_level_0" {
		t.Fatalf("RDAP error = %+v", body)
	}
}
