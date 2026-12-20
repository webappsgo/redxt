package main

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

type agentDHCPRelayDatagram struct {
	Family        string
	InterfaceName string
	Target        *net.UDPAddr
	Payload       []byte
}

func processAgentDHCPv4Datagram(payload []byte, source, upstream *net.UDPAddr, agentID, interfaceName string,
	assignments []DHCPRelayAssignment, interfaceAddresses []string) ([]agentDHCPRelayDatagram, error) {
	if source == nil || upstream == nil || source.IP.To4() == nil || upstream.IP.To4() == nil {
		return nil, fmt.Errorf("invalid DHCPv4 relay peer or upstream address")
	}
	packet, err := dhcpv4.ParsePacket(payload)
	if err != nil {
		return nil, err
	}
	switch {
	case source.Port == dhcpv4.DHCPClientPort && packet.Op == dhcpv4.BOOTPRequest:
		relayPackets, err := agentDHCPv4RelayPackets(packet, assignments, agentID, interfaceName, interfaceAddresses)
		if err != nil {
			return nil, err
		}
		result := make([]agentDHCPRelayDatagram, 0, len(relayPackets))
		for _, relayPacket := range relayPackets {
			wire, err := dhcpv4.MarshalPacket(relayPacket)
			if err != nil {
				return nil, err
			}
			result = append(result, agentDHCPRelayDatagram{
				Family: "ipv4", InterfaceName: interfaceName, Target: cloneAgentUDPAddr(upstream), Payload: wire,
			})
		}
		return result, nil
	case source.Port == dhcpv4.DHCPServerPort && packet.Op == dhcpv4.BOOTPReply:
		if !source.IP.To4().Equal(upstream.IP.To4()) {
			return nil, fmt.Errorf("DHCPv4 relay response source does not match the configured primary")
		}
		identity, err := dhcpv4.ParseRelayAgentInformation(packet.Options[dhcpv4.OptionRelayAgentInformation])
		if err != nil || identity.AgentID != agentID {
			return nil, fmt.Errorf("DHCPv4 relay response has an unknown agent identity")
		}
		var result []agentDHCPRelayDatagram
		for _, assignment := range assignments {
			if assignment.Family != "ipv4" || assignment.InterfaceName != interfaceName ||
				assignment.ScopeID != identity.ScopeID ||
				identity.CircuitID != dhcpv4.RelayCircuitID(assignment.ScopeID, assignment.SiteID, assignment.InterfaceName) {
				continue
			}
			clientPacket, err := agentDHCPv4RelayResponse(packet, assignment, agentID, interfaceAddresses)
			if err != nil {
				return nil, err
			}
			wire, err := dhcpv4.MarshalPacket(clientPacket)
			if err != nil {
				return nil, err
			}
			result = append(result, agentDHCPRelayDatagram{
				Family: "ipv4", InterfaceName: interfaceName,
				Target: agentDHCPv4ClientTarget(clientPacket), Payload: wire,
			})
		}
		if len(result) != 1 {
			return nil, fmt.Errorf("DHCPv4 relay response does not identify exactly one assigned scope")
		}
		return result, nil
	default:
		return nil, fmt.Errorf("DHCPv4 relay packet has an unexpected source port or operation")
	}
}

func agentDHCPv4ClientTarget(packet dhcpv4.Packet) *net.UDPAddr {
	typeValue, _ := packet.MessageType()
	if typeValue == dhcpv4.MessageNak {
		return &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.DHCPClientPort}
	}
	if address := packet.CIAddr.To4(); address != nil && !address.Equal(net.IPv4zero) {
		return &net.UDPAddr{IP: append(net.IP(nil), address...), Port: dhcpv4.DHCPClientPort}
	}
	if packet.Flags&dhcpv4.BroadcastFlag != 0 || packet.YIAddr.To4() == nil {
		return &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.DHCPClientPort}
	}
	return &net.UDPAddr{IP: append(net.IP(nil), packet.YIAddr.To4()...), Port: dhcpv4.DHCPClientPort}
}

func processAgentDHCPv6Datagram(payload []byte, source, upstream *net.UDPAddr, agentID, interfaceName string,
	assignments []DHCPRelayAssignment, interfaceAddresses []string) ([]agentDHCPRelayDatagram, error) {
	if source == nil || upstream == nil || source.IP.To4() != nil || upstream.IP.To4() != nil {
		return nil, fmt.Errorf("invalid DHCPv6 relay peer or upstream address")
	}
	packet, err := dhcpv6.ParsePacket(payload)
	if err != nil {
		return nil, err
	}
	switch {
	case source.Port == dhcpv6.ClientPort && packet.MessageType != dhcpv6.MessageRelayForward && packet.MessageType != dhcpv6.MessageRelayReply:
		peer, ok := netip.AddrFromSlice(source.IP)
		if !ok {
			return nil, fmt.Errorf("invalid DHCPv6 client address")
		}
		relayPackets, err := agentDHCPv6RelayPackets(packet, peer.Unmap(), assignments, agentID, interfaceName, interfaceAddresses)
		if err != nil {
			return nil, err
		}
		result := make([]agentDHCPRelayDatagram, 0, len(relayPackets))
		for _, relayPacket := range relayPackets {
			wire, err := dhcpv6.MarshalPacket(relayPacket)
			if err != nil {
				return nil, err
			}
			result = append(result, agentDHCPRelayDatagram{
				Family: "ipv6", InterfaceName: interfaceName, Target: cloneAgentUDPAddr(upstream), Payload: wire,
			})
		}
		return result, nil
	case source.Port == dhcpv6.ServerPort && packet.MessageType == dhcpv6.MessageRelayReply:
		if !source.IP.Equal(upstream.IP) {
			return nil, fmt.Errorf("DHCPv6 relay response source does not match the configured primary")
		}
		identity, err := agentDHCPv6OuterIdentity(packet)
		if err != nil || identity.AgentID != agentID || identity.InterfaceName != interfaceName {
			return nil, fmt.Errorf("DHCPv6 relay response has an unknown agent identity")
		}
		var result []agentDHCPRelayDatagram
		for _, assignment := range assignments {
			if assignment.Family != "ipv6" || assignment.InterfaceName != interfaceName ||
				assignment.ScopeID != identity.ScopeID || assignment.SiteID != identity.SiteID {
				continue
			}
			clientPacket, err := agentDHCPv6RelayResponse(packet, assignment, agentID)
			if err != nil {
				return nil, err
			}
			wire, err := dhcpv6.MarshalPacket(clientPacket)
			if err != nil {
				return nil, err
			}
			peer := packet.PeerAddress
			if !peer.IsValid() || peer.IsUnspecified() {
				peer = netip.MustParseAddr("ff02::1:2")
			}
			result = append(result, agentDHCPRelayDatagram{
				Family: "ipv6", InterfaceName: interfaceName,
				Target: &net.UDPAddr{IP: peer.AsSlice(), Port: dhcpv6.ClientPort, Zone: interfaceName}, Payload: wire,
			})
		}
		if len(result) != 1 {
			return nil, fmt.Errorf("DHCPv6 relay response does not identify exactly one assigned scope")
		}
		return result, nil
	default:
		return nil, fmt.Errorf("DHCPv6 relay packet has an unexpected source port or message type")
	}
}

func agentDHCPv6OuterIdentity(packet dhcpv6.Packet) (dhcpv6.RelayInterfaceID, error) {
	if packet.MessageType != dhcpv6.MessageRelayReply {
		return dhcpv6.RelayInterfaceID{}, fmt.Errorf("not a DHCPv6 relay reply")
	}
	var encoded []byte
	for _, option := range packet.Options {
		if option.Code == dhcpv6.OptionInterfaceID {
			if encoded != nil {
				return dhcpv6.RelayInterfaceID{}, fmt.Errorf("duplicate DHCPv6 Interface-ID")
			}
			encoded = option.Data
		}
	}
	if encoded == nil {
		return dhcpv6.RelayInterfaceID{}, fmt.Errorf("missing DHCPv6 Interface-ID")
	}
	return dhcpv6.ParseRelayInterfaceID(encoded)
}

func cloneAgentUDPAddr(address *net.UDPAddr) *net.UDPAddr {
	if address == nil {
		return nil
	}
	clone := *address
	clone.IP = append(net.IP(nil), address.IP...)
	return &clone
}
