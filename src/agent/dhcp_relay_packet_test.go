package main

import (
	"net"
	"net/netip"
	"testing"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

func TestAgentDHCPv4RelayPacketsPreserveScopeAndSiteIdentity(t *testing.T) {
	assignments := []DHCPRelayAssignment{
		{ScopeID: 8, Family: "ipv4", Subnet: "192.168.2.0/24", SiteID: "remote-a", InterfaceName: "eth0"},
		{ScopeID: 9, Family: "ipv4", Subnet: "192.168.2.0/24", SiteID: "remote-b", InterfaceName: "eth0"},
		{ScopeID: 10, Family: "ipv4", Subnet: "192.168.2.0/24", SiteID: "other-interface", InterfaceName: "eth1"},
	}
	request := dhcpv4.Packet{Op: dhcpv4.BOOTPRequest, Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}}}
	packets, err := agentDHCPv4RelayPackets(request, assignments, "agent-a", "eth0", []string{"192.168.2.10/24"})
	if err != nil || len(packets) != 2 {
		t.Fatalf("agentDHCPv4RelayPackets() = %d packets, error %v; want two assigned scopes", len(packets), err)
	}
	for index, assignment := range assignments[:2] {
		packet := packets[index]
		if packet.GIAddr.To4().String() != "192.168.2.10" {
			t.Errorf("packet %d GIAddr = %v", index, packet.GIAddr)
		}
		identity, err := dhcpv4.ParseRelayAgentInformation(packet.Options[dhcpv4.OptionRelayAgentInformation])
		if err != nil || identity.AgentID != "agent-a" || identity.ScopeID != assignment.ScopeID ||
			identity.CircuitID != dhcpv4.RelayCircuitID(assignment.ScopeID, assignment.SiteID, assignment.InterfaceName) {
			t.Errorf("packet %d relay identity = %+v, error %v", index, identity, err)
		}
	}
}

func TestAgentDHCPv4RelayResponseRequiresItsAssignedScope(t *testing.T) {
	assignment := DHCPRelayAssignment{ScopeID: 8, Family: "ipv4", Subnet: "192.168.2.0/24", SiteID: "remote-a", InterfaceName: "eth0"}
	identity, err := dhcpv4.EncodeRelayAgentInformation("agent-a", assignment.ScopeID, assignment.SiteID, assignment.InterfaceName)
	if err != nil {
		t.Fatal(err)
	}
	response := dhcpv4.Packet{Op: dhcpv4.BOOTPReply, GIAddr: net.IPv4(192, 168, 2, 10), Options: map[byte][]byte{dhcpv4.OptionRelayAgentInformation: identity}}
	if _, err := agentDHCPv4RelayResponse(response, assignment, "agent-a", []string{"192.168.2.10/24"}); err != nil {
		t.Fatalf("agentDHCPv4RelayResponse rejected its assignment: %v", err)
	}
	assignment.ScopeID++
	if _, err := agentDHCPv4RelayResponse(response, assignment, "agent-a", []string{"192.168.2.10/24"}); err == nil {
		t.Fatal("agentDHCPv4RelayResponse accepted a different scope")
	}
}

func TestAgentDHCPv6RelayPacketsPreserveScopeAndSiteIdentity(t *testing.T) {
	assignments := []DHCPRelayAssignment{
		{ScopeID: 8, Family: "ipv6", Subnet: "2001:db8:2::/64", SiteID: "remote-a", InterfaceName: "eth0"},
		{ScopeID: 9, Family: "ipv6", Subnet: "2001:db8:2::/64", SiteID: "remote-b", InterfaceName: "eth0"},
		{ScopeID: 10, Family: "ipv6", Subnet: "2001:db8:2::/64", SiteID: "other-interface", InterfaceName: "eth1"},
	}
	request := dhcpv6.Packet{MessageType: dhcpv6.MessageSolicit, TransactionID: 17}
	packets, err := agentDHCPv6RelayPackets(request, netip.MustParseAddr("fe80::20"), assignments,
		"agent-a", "eth0", []string{"2001:db8:2::10/64"})
	if err != nil || len(packets) != 2 {
		t.Fatalf("agentDHCPv6RelayPackets() = %d packets, error %v; want two assigned scopes", len(packets), err)
	}
	for index, assignment := range assignments[:2] {
		var identity []byte
		for _, option := range packets[index].Options {
			if option.Code == dhcpv6.OptionInterfaceID {
				identity = option.Data
			}
		}
		parsed, err := dhcpv6.ParseRelayInterfaceID(identity)
		if err != nil || parsed.AgentID != "agent-a" || parsed.ScopeID != assignment.ScopeID ||
			parsed.SiteID != assignment.SiteID || parsed.InterfaceName != assignment.InterfaceName {
			t.Errorf("packet %d relay identity = %+v, error %v", index, parsed, err)
		}
	}
}

func TestAgentDHCPv6RelayResponseRequiresItsAssignedScope(t *testing.T) {
	assignment := DHCPRelayAssignment{ScopeID: 8, Family: "ipv6", Subnet: "2001:db8:2::/64", SiteID: "remote-a", InterfaceName: "eth0"}
	forward, err := dhcpv6.EncapsulateRelayForward(
		dhcpv6.Packet{MessageType: dhcpv6.MessageSolicit, TransactionID: 17},
		netip.MustParseAddr("2001:db8:2::10"), netip.MustParseAddr("fe80::20"),
		dhcpv6.RelayInterfaceID{AgentID: "agent-a", ScopeID: assignment.ScopeID, SiteID: assignment.SiteID, InterfaceName: assignment.InterfaceName},
	)
	if err != nil {
		t.Fatal(err)
	}
	response, err := dhcpv6.WrapRelayReply([]dhcpv6.Packet{forward}, dhcpv6.Packet{MessageType: dhcpv6.MessageAdvertise, TransactionID: 17})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentDHCPv6RelayResponse(response, assignment, "agent-a"); err != nil {
		t.Fatalf("agentDHCPv6RelayResponse rejected its assignment: %v", err)
	}
	assignment.ScopeID++
	if _, err := agentDHCPv6RelayResponse(response, assignment, "agent-a"); err == nil {
		t.Fatal("agentDHCPv6RelayResponse accepted a different scope")
	}
}
