package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

func TestAgentHealthHTTPListenerCanBindConfiguredSocket(t *testing.T) {
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve health port: %v", err)
	}
	port := reservation.Addr().(*net.TCPAddr).Port
	if err := reservation.Close(); err != nil {
		t.Fatalf("release reserved health port: %v", err)
	}
	listener, err := bindAgentHealthHTTPListener(HTTPListenerConfig{Address: "127.0.0.1", Port: port})
	if err != nil {
		t.Fatalf("bind agent health listener: %v", err)
	}
	if listener.Addr().(*net.TCPAddr).Port != port {
		t.Fatalf("bound health port = %d, want %d", listener.Addr().(*net.TCPAddr).Port, port)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("close health listener: %v", err)
	}
}

func TestAgentDHCPRelayListenerStartsAndClosesPreboundIPv4Socket(t *testing.T) {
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
	if err := listener.SetAssignments(nil); err != nil {
		t.Fatalf("SetAssignments(empty): %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestAgentDHCPRelayListenerRequiresPrimaryBeforeApplyingScope(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	listener, err := startAgentDHCPRelayListener(context.Background(), conn, nil, nil, nil, "agent-a", nil, nil)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("startAgentDHCPRelayListener: %v", err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	assignment := localAgentDHCPv4RelayAssignment(t)
	if err := listener.SetAssignments([]DHCPRelayAssignment{assignment}); err == nil || !strings.Contains(err.Error(), "primary address") {
		t.Fatalf("SetAssignments without upstream error = %v", err)
	}
	if len(listener.assignmentSnapshot()) != 0 {
		t.Fatal("failed assignment update changed active policy")
	}
	first := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: dhcpv4.DHCPServerPort}
	if err := listener.SetUpstreams(first, nil); err != nil {
		t.Fatalf("SetUpstreams: %v", err)
	}
	if err := listener.SetAssignments([]DHCPRelayAssignment{assignment}); err != nil {
		t.Fatalf("SetAssignments with upstream: %v", err)
	}
	second := &net.UDPAddr{IP: net.ParseIP("192.0.2.11"), Port: dhcpv4.DHCPServerPort}
	if err := listener.SetUpstreams(second, nil); err != nil {
		t.Fatalf("SetUpstreams after primary change: %v", err)
	}
	upstream, _ := listener.upstreamSnapshot()
	if upstream == nil || !upstream.IP.Equal(second.IP) {
		t.Fatalf("updated IPv4 primary = %v", upstream)
	}
}

func localAgentDHCPv4RelayAssignment(t *testing.T) DHCPRelayAssignment {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("Interfaces: %v", err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Is4() {
				return DHCPRelayAssignment{ScopeID: 1, Family: "ipv4", Subnet: prefix.Masked().String(), SiteID: "site-a", InterfaceName: iface.Name}
			}
		}
	}
	t.Skip("no non-loopback IPv4 interface is available")
	return DHCPRelayAssignment{}
}

func TestAgentDHCPRelayListenerRequiresFamilySpecificPrimaryPorts(t *testing.T) {
	if validAgentDHCPRelayUpstream(&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: dhcpv4.DHCPServerPort}, true) != true {
		t.Fatal("valid DHCPv4 upstream rejected")
	}
	if validAgentDHCPRelayUpstream(&net.UDPAddr{IP: net.ParseIP("2001:db8::10"), Port: dhcpv6.ServerPort}, false) != true {
		t.Fatal("valid DHCPv6 upstream rejected")
	}
	if validAgentDHCPRelayUpstream(&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: dhcpv6.ServerPort}, false) {
		t.Fatal("DHCPv6 upstream accepted an IPv4 address")
	}
	if validAgentDHCPRelayUpstream(&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: dhcpv4.DHCPClientPort}, true) {
		t.Fatal("DHCPv4 upstream accepted the client port")
	}
}
