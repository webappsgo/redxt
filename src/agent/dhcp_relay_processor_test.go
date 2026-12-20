package main

import (
	"net"
	"net/netip"
	"testing"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

func TestProcessAgentDHCPv4DatagramRelaysPerScopeAndRoutesReply(t *testing.T) {
	assignments := []DHCPRelayAssignment{
		{ScopeID: 8, Family: "ipv4", Subnet: "192.168.2.0/24", SiteID: "site-a", InterfaceName: "eth0"},
		{ScopeID: 9, Family: "ipv4", Subnet: "192.168.2.0/24", SiteID: "site-b", InterfaceName: "eth0"},
	}
	request := dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, CHAddr: []byte{0, 1, 2, 3, 4, 5}, XID: 11,
		Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}},
	}
	requestWire, err := dhcpv4.MarshalPacket(request)
	if err != nil {
		t.Fatal(err)
	}
	upstream := &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: dhcpv4.DHCPServerPort}
	client := &net.UDPAddr{IP: net.IPv4zero, Port: dhcpv4.DHCPClientPort}
	forwarded, err := processAgentDHCPv4Datagram(requestWire, client, upstream, "agent-a", "eth0", assignments, []string{"192.168.2.10/24"})
	if err != nil || len(forwarded) != 2 {
		t.Fatalf("processAgentDHCPv4Datagram() = %d packets, error %v; want two", len(forwarded), err)
	}
	var firstRelay dhcpv4.Packet
	for index, result := range forwarded {
		parsed, err := dhcpv4.ParsePacket(result.Payload)
		if err != nil || result.Target.Port != dhcpv4.DHCPServerPort || parsed.GIAddr.To4().String() != "192.168.2.10" {
			t.Fatalf("forwarded packet %d = %+v, parse error %v", index, result, err)
		}
		if index == 0 {
			firstRelay = parsed
		}
	}
	identity, err := dhcpv4.ParseRelayAgentInformation(firstRelay.Options[dhcpv4.OptionRelayAgentInformation])
	if err != nil || identity.ScopeID != assignments[0].ScopeID || identity.AgentID != "agent-a" {
		t.Fatalf("first forwarded identity = %+v, error %v", identity, err)
	}
	response := dhcpv4.Packet{
		Op: dhcpv4.BOOTPReply, HType: request.HType, HLen: request.HLen, CHAddr: request.CHAddr,
		XID: request.XID, YIAddr: net.IPv4(192, 168, 2, 100), GIAddr: net.IPv4(192, 168, 2, 10),
		Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageOffer}, dhcpv4.OptionRelayAgentInformation: firstRelay.Options[dhcpv4.OptionRelayAgentInformation]},
	}
	responseWire, err := dhcpv4.MarshalPacket(response)
	if err != nil {
		t.Fatal(err)
	}
	returned, err := processAgentDHCPv4Datagram(responseWire, upstream, upstream, "agent-a", "eth0", assignments, []string{"192.168.2.10/24"})
	if err != nil || len(returned) != 1 || !returned[0].Target.IP.Equal(net.IPv4(192, 168, 2, 100)) || returned[0].Target.Port != dhcpv4.DHCPClientPort {
		t.Fatalf("client response = %+v, error %v", returned, err)
	}
	wrongPrimary := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: dhcpv4.DHCPServerPort}
	if _, err := processAgentDHCPv4Datagram(responseWire, upstream, wrongPrimary, "agent-a", "eth0", assignments, []string{"192.168.2.10/24"}); err == nil {
		t.Fatal("processor accepted a response from an unconfigured primary")
	}
}

func TestProcessAgentDHCPv6DatagramRelaysPerScopeAndRoutesReply(t *testing.T) {
	assignments := []DHCPRelayAssignment{
		{ScopeID: 8, Family: "ipv6", Subnet: "2001:db8:2::/64", SiteID: "site-a", InterfaceName: "eth0"},
		{ScopeID: 9, Family: "ipv6", Subnet: "2001:db8:2::/64", SiteID: "site-b", InterfaceName: "eth0"},
	}
	requestWire, err := dhcpv6.MarshalPacket(dhcpv6.Packet{MessageType: dhcpv6.MessageSolicit, TransactionID: 11})
	if err != nil {
		t.Fatal(err)
	}
	upstream := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: dhcpv6.ServerPort}
	client := &net.UDPAddr{IP: net.ParseIP("fe80::20"), Port: dhcpv6.ClientPort, Zone: "eth0"}
	forwarded, err := processAgentDHCPv6Datagram(requestWire, client, upstream, "agent-a", "eth0", assignments, []string{"2001:db8:2::10/64"})
	if err != nil || len(forwarded) != 2 {
		t.Fatalf("processAgentDHCPv6Datagram() = %d packets, error %v; want two", len(forwarded), err)
	}
	parsed, err := dhcpv6.ParsePacket(forwarded[0].Payload)
	if err != nil || parsed.MessageType != dhcpv6.MessageRelayForward || forwarded[0].Target.Port != dhcpv6.ServerPort {
		t.Fatalf("forwarded DHCPv6 packet = %+v, parse error %v", forwarded[0], err)
	}
	inner, chain, err := dhcpv6.UnwrapRelayForward(parsed)
	if err != nil || inner.TransactionID != 11 || len(chain) != 1 {
		t.Fatalf("unwrapped DHCPv6 packet = %+v, chain %d, error %v", inner, len(chain), err)
	}
	response, err := dhcpv6.WrapRelayReply(chain, dhcpv6.Packet{MessageType: dhcpv6.MessageAdvertise, TransactionID: 11})
	if err != nil {
		t.Fatal(err)
	}
	responseWire, err := dhcpv6.MarshalPacket(response)
	if err != nil {
		t.Fatal(err)
	}
	returned, err := processAgentDHCPv6Datagram(responseWire, upstream, upstream, "agent-a", "eth0", assignments, []string{"2001:db8:2::10/64"})
	wantPeer := netip.MustParseAddr("fe80::20")
	if err != nil || len(returned) != 1 || returned[0].Target.Port != dhcpv6.ClientPort || returned[0].Target.Zone != "eth0" {
		t.Fatalf("client DHCPv6 response = %+v, error %v", returned, err)
	}
	gotPeer, ok := netip.AddrFromSlice(returned[0].Target.IP)
	if !ok || gotPeer != wantPeer {
		t.Fatalf("client DHCPv6 response target = %v, want %s", returned[0].Target.IP, wantPeer)
	}
}
