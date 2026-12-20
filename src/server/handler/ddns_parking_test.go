package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/service"
)

func TestDDNSParkingMiddlewareServesSanitizedParkedPage(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	owner, err := ts.svc.Register(ctx, service.RegisterInput{
		Username: "ddnsparking", Email: "ddnsparking@example.test", Password: "Correct-Horse9-Battery",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	org, err := ts.svc.CreateOrg(ctx, owner.ID, service.CreateOrgInput{Slug: "ddns-parking", Name: "DDNS parking"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	zone, err := ts.svc.CreateZone(ctx, org.ID, owner.ID, service.ZoneInput{Name: "parking.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = ts.svc.Store().VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	ts.handler.config.Server.Features.DDNS.ParentZones = []string{"parking.example.test"}
	created, err := ts.svc.CreateDDNSHost(ctx, org.ID, owner.ID, service.CreateDDNSHostInput{Hostname: "node.parking.example.test"})
	if err != nil {
		t.Fatalf("CreateDDNSHost: %v", err)
	}
	if err = ts.svc.Store().UpdateDDNSHostSettings(ctx, org.ID, created.Host.ID, true, "# Welcome\n\n<script>alert(1)</script>", "", "", 0, owner.ID); err != nil {
		t.Fatalf("UpdateDDNSHostSettings: %v", err)
	}

	middleware := DDNSParkingMiddleware(ts.handler.config, ts.svc.Store())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "http://node.parking.example.test/", nil)
	res := httptest.NewRecorder()
	middleware.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "<h1>This hostname is parked</h1>") {
		t.Fatalf("parking response = %d %q", res.Code, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), "Welcome") || strings.Contains(res.Body.String(), "script") || strings.Contains(res.Body.String(), "alert(1)") {
		t.Fatalf("parking page did not safely render user content: %s", res.Body.String())
	}
	if res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("parking response security headers = %#v", res.Header())
	}
}

func TestDDNSParkingMiddlewareFallsThroughForUnknownHostAndRejectsUnparkedHost(t *testing.T) {
	ts := newTestServer(t)
	ctx := context.Background()
	owner, err := ts.svc.Register(ctx, service.RegisterInput{
		Username: "ddnsunparked", Email: "ddnsunparked@example.test", Password: "Correct-Horse9-Battery",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	org, err := ts.svc.CreateOrg(ctx, owner.ID, service.CreateOrgInput{Slug: "ddns-unparked", Name: "DDNS unparked"})
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	zone, err := ts.svc.CreateZone(ctx, org.ID, owner.ID, service.ZoneInput{Name: "parking.example.test"})
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if err = ts.svc.Store().VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatalf("VerifyZone: %v", err)
	}
	ts.handler.config.Server.Features.DDNS.ParentZones = []string{"parking.example.test"}
	if _, err = ts.svc.CreateDDNSHost(ctx, org.ID, owner.ID, service.CreateDDNSHostInput{Hostname: "node.parking.example.test"}); err != nil {
		t.Fatalf("CreateDDNSHost: %v", err)
	}

	fallback := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	middleware := DDNSParkingMiddleware(ts.handler.config, ts.svc.Store())(fallback)
	for _, test := range []struct {
		host string
		want int
	}{
		{host: "node.parking.example.test", want: http.StatusNotFound},
		{host: "unknown.parking.example.test", want: http.StatusNoContent},
		{host: "node.notparking.example.test", want: http.StatusNoContent},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://"+test.host+"/", nil)
		res := httptest.NewRecorder()
		middleware.ServeHTTP(res, req)
		if res.Code != test.want {
			t.Errorf("host %q status = %d, want %d", test.host, res.Code, test.want)
		}
	}
}
