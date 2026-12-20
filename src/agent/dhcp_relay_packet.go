package main

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

func agentDHCPv4RelayPackets(request dhcpv4.Packet, assignments []DHCPRelayAssignment, agentID, interfaceName string, addresses []string) ([]dhcpv4.Packet, error) {
	packets := make([]dhcpv4.Packet, 0)
	for _, assignment := range assignments {
		if assignment.Family != "ipv4" || assignment.InterfaceName != interfaceName {
			continue
		}
		link, err := agentDHCPRelayLinkAddress(assignment, addresses)
		if err != nil {
			return nil, err
		}
		packet, err := dhcpv4.EncapsulateRelayRequest(request, net.IP(link.AsSlice()), agentID,
			assignment.ScopeID, assignment.SiteID, assignment.InterfaceName)
		if err != nil {
			return nil, err
		}
		packets = append(packets, packet)
	}
	return packets, nil
}

func agentDHCPv4RelayResponse(response dhcpv4.Packet, assignment DHCPRelayAssignment, agentID string, addresses []string) (dhcpv4.Packet, error) {
	if assignment.Family != "ipv4" {
		return dhcpv4.Packet{}, fmt.Errorf("DHCPv4 response has a non-IPv4 relay assignment")
	}
	link, err := agentDHCPRelayLinkAddress(assignment, addresses)
	if err != nil {
		return dhcpv4.Packet{}, err
	}
	return dhcpv4.DecapsulateRelayResponse(response, net.IP(link.AsSlice()), agentID,
		assignment.ScopeID, assignment.SiteID, assignment.InterfaceName)
}

func agentDHCPv6RelayPackets(request dhcpv6.Packet, peerAddress netip.Addr, assignments []DHCPRelayAssignment, agentID, interfaceName string, addresses []string) ([]dhcpv6.Packet, error) {
	packets := make([]dhcpv6.Packet, 0)
	for _, assignment := range assignments {
		if assignment.Family != "ipv6" || assignment.InterfaceName != interfaceName {
			continue
		}
		link, err := agentDHCPRelayLinkAddress(assignment, addresses)
		if err != nil {
			return nil, err
		}
		if !link.Is6() || link.Is4In6() {
			return nil, fmt.Errorf("DHCPv6 relay link address is not IPv6")
		}
		forward, err := dhcpv6.EncapsulateRelayForward(request, link, peerAddress, dhcpv6.RelayInterfaceID{
			AgentID: agentID, ScopeID: assignment.ScopeID, SiteID: assignment.SiteID, InterfaceName: assignment.InterfaceName,
		})
		if err != nil {
			return nil, err
		}
		packets = append(packets, forward)
	}
	return packets, nil
}

func agentDHCPv6RelayResponse(response dhcpv6.Packet, assignment DHCPRelayAssignment, agentID string) (dhcpv6.Packet, error) {
	if assignment.Family != "ipv6" {
		return dhcpv6.Packet{}, fmt.Errorf("DHCPv6 response has a non-IPv6 relay assignment")
	}
	return dhcpv6.DecapsulateRelayReply(response, dhcpv6.RelayInterfaceID{
		AgentID: agentID, ScopeID: assignment.ScopeID, SiteID: assignment.SiteID, InterfaceName: assignment.InterfaceName,
	})
}
