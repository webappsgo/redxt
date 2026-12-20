package service

import (
	"net"
	"net/netip"
	"testing"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

func TestValidateOrgDHCPv4RelayBindsPacketToAssignedScope(t *testing.T) {
	const agentID, siteID, interfaceName = "agent-42", "site-a", "eth0"
	link := net.IPv4(192, 0, 2, 1)
	assignment := OrgDHCPv4Assignment{
		ScopeID: 7, RelayAgentID: agentID, RelaySiteID: siteID, RelayInterface: interfaceName,
	}
	makeRequest := func(scopeID int64, site string) dhcpv4.Request {
		packet, err := dhcpv4.EncapsulateRelayRequest(dhcpv4.Packet{
			Op: dhcpv4.BOOTPRequest, Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}},
		}, link, agentID, scopeID, site, interfaceName)
		if err != nil {
			t.Fatal(err)
		}
		return dhcpv4.Request{Packet: packet}
	}

	if !validateOrgDHCPv4Relay(makeRequest(7, siteID), assignment) {
		t.Fatal("accepted relay identity matching the authorized scope")
	}
	for name, test := range map[string]struct {
		request    dhcpv4.Request
		assignment OrgDHCPv4Assignment
	}{
		"wrong scope":      {request: makeRequest(8, siteID), assignment: assignment},
		"wrong site":       {request: makeRequest(7, "site-b"), assignment: assignment},
		"wrong assignment": {request: makeRequest(7, siteID), assignment: OrgDHCPv4Assignment{ScopeID: 7}},
		"relay option without giaddr": {request: func() dhcpv4.Request {
			request := makeRequest(7, siteID)
			request.Packet.GIAddr = net.IPv4zero
			return request
		}(), assignment: assignment},
	} {
		t.Run(name, func(t *testing.T) {
			if validateOrgDHCPv4Relay(test.request, test.assignment) {
				t.Fatal("accepted relay identity outside the authorized assignment")
			}
		})
	}
	if !validateOrgDHCPv4Relay(dhcpv4.Request{}, OrgDHCPv4Assignment{}) {
		t.Fatal("rejected a direct packet for a direct scope")
	}
}

func TestValidateOrgDHCPv6RelayBindsPacketToAssignedScope(t *testing.T) {
	identity := dhcpv6.RelayInterfaceID{AgentID: "agent-42", ScopeID: 7, SiteID: "site-a", InterfaceName: "eth0"}
	interfaceID, err := dhcpv6.EncodeRelayInterfaceID(identity)
	if err != nil {
		t.Fatal(err)
	}
	request := dhcpv6.Request{RelayChain: []dhcpv6.Packet{{
		MessageType: dhcpv6.MessageRelayForward,
		Options:     []dhcpv6.Option{{Code: dhcpv6.OptionInterfaceID, Data: interfaceID}},
	}}}
	assignment := OrgDHCPv6Assignment{
		ScopeID: 7, RelayAgentID: identity.AgentID, RelaySiteID: identity.SiteID, RelayInterface: identity.InterfaceName,
	}
	if !validateOrgDHCPv6Relay(request, assignment) {
		t.Fatal("accepted relay identity matching the authorized scope")
	}
	wrongScope := assignment
	wrongScope.ScopeID = 8
	wrongInterfaceID, err := dhcpv6.EncodeRelayInterfaceID(dhcpv6.RelayInterfaceID{
		AgentID: identity.AgentID, ScopeID: 8, SiteID: identity.SiteID, InterfaceName: identity.InterfaceName,
	})
	if err != nil {
		t.Fatal(err)
	}
	wrongScopeRequest := request
	wrongScopeRequest.RelayChain = []dhcpv6.Packet{{Options: []dhcpv6.Option{{Code: dhcpv6.OptionInterfaceID, Data: wrongInterfaceID}}}}
	if validateOrgDHCPv6Relay(wrongScopeRequest, assignment) || validateOrgDHCPv6Relay(request, wrongScope) {
		t.Fatal("accepted a relay identity for another scope")
	}
	duplicate := request
	duplicate.RelayChain = append(append([]dhcpv6.Packet(nil), request.RelayChain...), request.RelayChain[0])
	if validateOrgDHCPv6Relay(duplicate, assignment) {
		t.Fatal("accepted duplicate matching relay identities")
	}
	if validateOrgDHCPv6Relay(request, OrgDHCPv6Assignment{}) {
		t.Fatal("accepted an unassigned relay identity")
	}
	if !validateOrgDHCPv6Relay(dhcpv6.Request{PeerIP: netip.MustParseAddr("fe80::1")}, OrgDHCPv6Assignment{}) {
		t.Fatal("rejected a direct packet for a direct scope")
	}
}
