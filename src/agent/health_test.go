package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/health"
	"github.com/webappsgo/redxt/src/mode"
)

func TestAgentHealthEndpointsReportListenerState(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for health test: %v", err)
	}
	cfg := DefaultConfig()
	cfg.Server.APIVersion = "v1"
	state := newAgentHealthState(cfg)
	state.setDatabase(true)
	state.setDNS(true, true)
	service, err := startAgentHealthService(listener, cfg, mode.State{Mode: mode.Production}, state)
	if err != nil {
		_ = listener.Close()
		t.Fatalf("start agent health service: %v", err)
	}
	t.Cleanup(func() {
		if err := service.Shutdown(); err != nil {
			t.Errorf("stop agent health service: %v", err)
		}
	})
	client := &http.Client{Timeout: 2 * time.Second}
	for _, path := range []string{"/healthz", "/api/v1/healthz"} {
		request, requestErr := http.NewRequest(http.MethodGet, "http://"+listener.Addr().String()+path, nil)
		if requestErr != nil {
			t.Fatalf("build %s request: %v", path, requestErr)
		}
		request.Header.Set("Accept", "application/json")
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		var document health.Response
		decodeErr := json.NewDecoder(response.Body).Decode(&document)
		_ = response.Body.Close()
		if decodeErr != nil {
			t.Fatalf("decode %s response: %v", path, decodeErr)
		}
		if response.StatusCode != http.StatusOK || document.Status != health.StatusHealthy || document.Checks.DNSListener != health.CheckOK {
			t.Errorf("GET %s status=%d document=%#v, want healthy Do53 listener", path, response.StatusCode, document)
		}
	}

	state.setDNS(false, true)
	request, err := http.NewRequest(http.MethodGet, "http://"+listener.Addr().String()+"/api/v1/healthz", nil)
	if err != nil {
		t.Fatalf("build unhealthy health request: %v", err)
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("GET unhealthy health endpoint: %v", err)
	}
	var document health.Response
	decodeErr := json.NewDecoder(response.Body).Decode(&document)
	_ = response.Body.Close()
	if decodeErr != nil {
		t.Fatalf("decode unhealthy response: %v", decodeErr)
	}
	if response.StatusCode != http.StatusServiceUnavailable || document.Status != health.StatusUnhealthy || document.Checks.DNSListener != health.CheckError {
		t.Fatalf("unhealthy response status=%d document=%#v", response.StatusCode, document)
	}
}

func TestAgentHealthEndpointTextAndMethodPolicy(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for health test: %v", err)
	}
	cfg := DefaultConfig()
	state := newAgentHealthState(cfg)
	state.setDatabase(true)
	state.setDNS(true, true)
	service, err := startAgentHealthService(listener, cfg, mode.State{Mode: mode.Production}, state)
	if err != nil {
		_ = listener.Close()
		t.Fatalf("start agent health service: %v", err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	client := &http.Client{Timeout: 2 * time.Second}
	request, err := http.NewRequest(http.MethodGet, "http://"+listener.Addr().String()+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/plain")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("GET text health: %v", err)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 32<<10))
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(string(body), "Status: healthy") {
		t.Fatalf("text health response status=%d type=%q err=%v body=%q", response.StatusCode, response.Header.Get("Content-Type"), readErr, body)
	}
	request, err = http.NewRequest(http.MethodGet, "http://"+listener.Addr().String()+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/html")
	response, err = client.Do(request)
	if err != nil {
		t.Fatalf("GET HTML health: %v", err)
	}
	body, readErr = io.ReadAll(io.LimitReader(response.Body, 32<<10))
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "text/html; charset=utf-8" || !strings.Contains(string(body), "<h1>redxt-agent</h1>") || strings.Contains(string(body), "<script") {
		t.Fatalf("HTML health response status=%d type=%q err=%v body=%q", response.StatusCode, response.Header.Get("Content-Type"), readErr, body)
	}
	request, err = http.NewRequest(http.MethodPost, "http://"+listener.Addr().String()+"/healthz", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err = client.Do(request)
	if err != nil {
		t.Fatalf("POST health: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed || response.Header.Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST health status=%d Allow=%q", response.StatusCode, response.Header.Get("Allow"))
	}
}

func TestAgentDHCPRelayAssignmentsReadyReflectsAppliedPolicy(t *testing.T) {
	wanted := []DHCPRelayAssignment{
		{ScopeID: 1, Family: "ipv4", Subnet: "192.0.2.0/24", SiteID: "site-a", InterfaceName: "eth0"},
		{ScopeID: 2, Family: "ipv6", Subnet: "2001:db8::/64", SiteID: "site-b", InterfaceName: "eth1"},
	}
	listener := &agentDHCPRelayListener{assignments: []DHCPRelayAssignment{wanted[1], wanted[0]}}
	if !agentDHCPRelayAssignmentsReady(wanted, listener) {
		t.Fatal("relay assignments were not recognized when applied in a different order")
	}
	listener.assignments = listener.assignments[:1]
	if agentDHCPRelayAssignmentsReady(wanted, listener) {
		t.Fatal("incomplete relay assignment state was reported ready")
	}
	if !agentDHCPRelayAssignmentsReady(nil, nil) {
		t.Fatal("empty relay assignment state should be ready")
	}
}
