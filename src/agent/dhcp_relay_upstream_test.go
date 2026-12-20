package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

func TestResolveAgentDHCPRelayUpstreamsUsesPrimaryHostByFamily(t *testing.T) {
	lookup := func(_ context.Context, network, host string) ([]net.IP, error) {
		if host != "primary.example.test" {
			t.Fatalf("lookup host = %q", host)
		}
		switch network {
		case "ip4":
			return []net.IP{net.ParseIP("192.0.2.20"), net.ParseIP("192.0.2.10")}, nil
		case "ip6":
			return []net.IP{net.ParseIP("2001:db8::20"), net.ParseIP("2001:db8::10")}, nil
		default:
			t.Fatalf("lookup network = %q", network)
			return nil, nil
		}
	}
	ipv4, ipv6, errs := resolveAgentDHCPRelayUpstreams(context.Background(), "https://primary.example.test/", lookup)
	if len(errs) != 0 {
		t.Fatalf("resolveAgentDHCPRelayUpstreams errors = %v", errs)
	}
	if ipv4 == nil || ipv4.IP.String() != "192.0.2.10" || ipv4.Port != dhcpv4.DHCPServerPort {
		t.Fatalf("IPv4 primary = %v", ipv4)
	}
	if ipv6 == nil || ipv6.IP.String() != "2001:db8::10" || ipv6.Port != dhcpv6.ServerPort {
		t.Fatalf("IPv6 primary = %v", ipv6)
	}
}

func TestResolveAgentDHCPRelayUpstreamsRejectsInvalidPrimaryURL(t *testing.T) {
	called := false
	lookup := func(context.Context, string, string) ([]net.IP, error) {
		called = true
		return nil, nil
	}
	if ipv4, ipv6, errs := resolveAgentDHCPRelayUpstreams(context.Background(), "file:///etc/passwd", lookup); ipv4 != nil || ipv6 != nil || len(errs) == 0 {
		t.Fatalf("invalid primary result = %v, %v, %v", ipv4, ipv6, errs)
	}
	if called {
		t.Fatal("invalid primary URL reached the resolver")
	}
}

func TestAgentDHCPRelayTracksHealthyClusterPrimary(t *testing.T) {
	var primaryAvailable atomic.Bool
	var primaryURL string
	var secondaryURL string
	primaryListener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Fatalf("listen primary: %v", err)
	}
	primary := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !primaryAvailable.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintf(w, `{"status":"healthy","cluster":{"primary":%q,"nodes":[%q,%q]}}`, primaryURL, primaryURL, secondaryURL)
	}))
	primary.Listener = primaryListener
	primary.StartTLS()
	defer primary.Close()
	primaryURL = primary.URL

	secondaryListener, err := net.Listen("tcp", "127.0.0.3:0")
	if err != nil {
		t.Fatalf("listen secondary: %v", err)
	}
	secondary := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"status":"healthy","cluster":{"primary":%q,"nodes":[%q,%q]}}`, primaryURL, primaryURL, secondaryURL)
	}))
	secondary.Listener = secondaryListener
	secondary.StartTLS()
	defer secondary.Close()
	secondaryURL = secondary.URL

	roots := x509.NewCertPool()
	roots.AddCert(primary.Certificate())
	roots.AddCert(secondary.Certificate())
	client := NewHTTPClient(secondaryURL, "agent-token")
	client.client = &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}},
	}
	cfg := DefaultConfig()
	cfg.Server.Primary = secondaryURL
	cfg.Server.Cluster = []string{primaryURL, secondaryURL}
	configPath := filepath.Join(t.TempDir(), "agent.yml")
	if err := refreshAgentCluster(client, cfg, configPath); err != nil {
		t.Fatalf("refresh while primary is unavailable: %v", err)
	}
	if client.BaseURL != secondaryURL || cfg.Server.Primary != secondaryURL {
		t.Fatalf("agent switched to unavailable primary: client=%q configured=%q", client.BaseURL, cfg.Server.Primary)
	}
	lookup := func(_ context.Context, network, host string) ([]net.IP, error) {
		if network != "ip4" {
			return nil, nil
		}
		return []net.IP{net.ParseIP(host)}, nil
	}
	upstream, _, errs := resolveAgentDHCPRelayUpstreams(context.Background(), client.BaseURL, lookup)
	if upstream == nil || upstream.IP.String() != "127.0.0.3" || len(errs) != 0 {
		t.Fatalf("relay upstream during primary outage = %v, errors=%v", upstream, errs)
	}

	primaryAvailable.Store(true)
	if err := refreshAgentCluster(client, cfg, configPath); err != nil {
		t.Fatalf("refresh after primary recovery: %v", err)
	}
	if client.BaseURL != primaryURL || cfg.Server.Primary != primaryURL {
		t.Fatalf("agent did not return to recovered primary: client=%q configured=%q", client.BaseURL, cfg.Server.Primary)
	}
	upstream, _, errs = resolveAgentDHCPRelayUpstreams(context.Background(), client.BaseURL, lookup)
	if upstream == nil || upstream.IP.String() != "127.0.0.2" || len(errs) != 0 {
		t.Fatalf("relay upstream after primary recovery = %v, errors=%v", upstream, errs)
	}
}

func TestSignedDHCPRelayPolicyUpdatesTheActiveListener(t *testing.T) {
	assignment := localAgentDHCPv4RelayAssignment(t)
	body, err := json.Marshal(agentDHCPRelayPolicy{Assignments: &[]DHCPRelayAssignment{assignment}})
	if err != nil {
		t.Fatal(err)
	}
	payload := agentPolicyPayload{Sequence: 1, Type: "dhcp.relay", Body: body}
	cfg := DefaultConfig()
	cfgPath := filepath.Join(t.TempDir(), "agent.yml")
	conn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	listener, err := startAgentDHCPRelayListener(context.Background(), conn, nil,
		&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: dhcpv4.DHCPServerPort}, nil,
		"agent-a", nil, nil)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("startAgentDHCPRelayListener: %v", err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	if err := applyAgentPolicyInstruction(cfg, "signing-key", payload, cfgPath, listener); err != nil {
		t.Fatalf("applyAgentPolicyInstruction: %v", err)
	}
	if len(listener.assignmentSnapshot()) != 1 || listener.assignmentSnapshot()[0] != assignment {
		t.Fatalf("active listener assignments = %+v", listener.assignmentSnapshot())
	}
	if cfg.LastPolicySequence != 1 || len(cfg.DHCPRelay) != 1 {
		t.Fatalf("persisted relay policy state: sequence=%d assignments=%+v", cfg.LastPolicySequence, cfg.DHCPRelay)
	}
}

func TestSignedDHCPRelayPolicyRequiresBoundListener(t *testing.T) {
	assignment := localAgentDHCPv4RelayAssignment(t)
	body, err := json.Marshal(agentDHCPRelayPolicy{Assignments: &[]DHCPRelayAssignment{assignment}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	err = applyAgentPolicyInstruction(cfg, "signing-key", agentPolicyPayload{
		Sequence: 1, Type: "dhcp.relay", Body: body,
	}, filepath.Join(t.TempDir(), "agent.yml"), (*agentDHCPRelayListener)(nil))
	if err == nil {
		t.Fatal("DHCP relay policy was accepted without prebound sockets")
	}
	if cfg.LastPolicySequence != 0 || len(cfg.DHCPRelay) != 0 {
		t.Fatalf("rejected policy changed state: sequence=%d assignments=%+v", cfg.LastPolicySequence, cfg.DHCPRelay)
	}
}
