package service

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/server/store"
)

// OrgDHCPv4Assignment binds a packet to an authorized scope and the stable
// server identifier advertised to clients on that link.
type OrgDHCPv4Assignment struct {
	OrgID            int64
	ScopeID          int64
	ServerIdentifier netip.Addr
	LeaseSeconds     uint32
	RelayAgentID     string
	RelaySiteID      string
	RelayInterface   string
}

func validateOrgDHCPv4Relay(request dhcpv4.Request, assignment OrgDHCPv4Assignment) bool {
	giaddr := request.Packet.GIAddr.To4()
	giaddrSet := giaddr != nil && !giaddr.IsUnspecified()
	_, option82Set := request.Packet.Options[dhcpv4.OptionRelayAgentInformation]
	if !giaddrSet && !option82Set {
		return assignment.RelayAgentID == "" && assignment.RelaySiteID == "" && assignment.RelayInterface == ""
	}
	if !giaddrSet || !option82Set || assignment.RelayAgentID == "" || assignment.RelaySiteID == "" || assignment.RelayInterface == "" {
		return false
	}
	identity, err := dhcpv4.ParseRelayAgentInformation(request.Packet.Options[dhcpv4.OptionRelayAgentInformation])
	return err == nil && identity.AgentID == assignment.RelayAgentID && identity.ScopeID == assignment.ScopeID &&
		identity.CircuitID == dhcpv4.RelayCircuitID(assignment.ScopeID, assignment.RelaySiteID, assignment.RelayInterface)
}

// OrgDHCPv4ScopeResolver must resolve scope ownership from trusted link,
// relay, and interface assignment data; subnet-prefix equality is insufficient.
// For relayed packets it returns the authorized agent, site, and interface so
// the handler can verify the packet's scope-bound Option 82 identity.
type OrgDHCPv4ScopeResolver func(context.Context, dhcpv4.Request) (OrgDHCPv4Assignment, error)

// OrgDHCPv4PacketHandler serves DHCPDISCOVER and DHCPREQUEST for a resolver-identified scope.
func (s *Service) OrgDHCPv4PacketHandler(resolve OrgDHCPv4ScopeResolver) dhcpv4.PacketHandler {
	return func(ctx context.Context, request dhcpv4.Request) (*dhcpv4.Packet, error) {
		architectures, hasPXEArchitecture, err := dhcpv4.PXEArchitectureTypes(request.Packet.Options)
		if err != nil {
			return nil, nil
		}
		isIPXE, err := dhcpv4.HasIPXEUserClass(request.Packet.Options)
		if err != nil {
			return nil, nil
		}
		messageType, err := request.Packet.MessageType()
		if err != nil {
			return nil, nil
		}
		if messageType != dhcpv4.MessageDiscover && messageType != dhcpv4.MessageRequest &&
			messageType != dhcpv4.MessageDecline && messageType != dhcpv4.MessageRelease &&
			messageType != dhcpv4.MessageInform {
			return nil, nil
		}
		clientHostname, clientFQDN, err := parseOrgDHCPv4ClientFQDN(request.Packet.Options)
		if err != nil {
			return nil, nil
		}
		if resolve == nil {
			return nil, errors.New("service: DHCPv4 scope resolver is required")
		}
		assignment, err := resolve(ctx, request)
		if err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) {
				return nil, nil
			}
			return nil, err
		}
		if !validateOrgDHCPv4Relay(request, assignment) {
			return nil, nil
		}
		serverID := assignment.ServerIdentifier
		if assignment.OrgID < 1 || assignment.ScopeID < 1 || !serverID.IsValid() || !serverID.Is4() ||
			serverID.IsUnspecified() || serverID.IsMulticast() {
			return nil, errors.New("service: DHCPv4 scope assignment is invalid")
		}
		if (messageType == dhcpv4.MessageDiscover || messageType == dhcpv4.MessageRequest) && assignment.LeaseSeconds == 0 {
			return nil, errors.New("service: DHCPv4 lease duration is required")
		}
		scope, err := s.store.OrgDHCPScope(ctx, assignment.OrgID, assignment.ScopeID)
		if err != nil {
			return nil, mapStoreErr(err)
		}
		if scope.Family != "ipv4" {
			return nil, errors.New("service: DHCPv4 assignment references a non-IPv4 scope")
		}
		prefix, err := netip.ParsePrefix(scope.Subnet)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
			return nil, errors.New("service: DHCPv4 scope subnet is invalid")
		}
		clientOptions, err := decodeOrgDHCPClientOptions(scope.ClientOptions, "ipv4")
		if err != nil {
			return nil, errors.New("service: DHCPv4 scope client options are invalid")
		}
		if messageType == dhcpv4.MessageInform {
			address, ok := netip.AddrFromSlice(request.Packet.CIAddr)
			if !ok || !address.Is4() || address.IsUnspecified() || !prefix.Contains(address) || !usableDHCPScopeAddress(prefix, address) {
				return nil, nil
			}
			reply := dhcpv4InformReply(serverID, prefix)
			appendOrgDHCPv4ClientOptions(reply.Options, clientOptions)
			appendOrgDHCPv4RelayAgentInformation(reply, request)
			return reply, nil
		}
		clientIdentifier, err := request.Packet.ClientIdentifier()
		if err != nil {
			return nil, nil
		}
		if messageType == dhcpv4.MessageRelease {
			if !validDHCPv4ClientMessageOptions(request.Packet.Options, messageType) {
				return nil, nil
			}
			if isDHCPv4ZeroAddress(request.Packet.CIAddr) {
				return nil, nil
			}
			selected, ok := request.Packet.Options[dhcpv4.OptionServerIdentifier]
			if !ok || len(selected) != 4 || !net.IP(selected).Equal(net.IP(serverID.AsSlice())) {
				return nil, nil
			}
			address, ok := netip.AddrFromSlice(request.Packet.CIAddr)
			if !ok || !address.Is4() || !prefix.Contains(address) || !usableDHCPScopeAddress(prefix, address) {
				return nil, nil
			}
			_, err := s.store.ReleaseOrgDHCPLeaseForClient(ctx, assignment.OrgID, assignment.ScopeID,
				clientIdentifier, address.String(), s.now())
			if errors.Is(err, store.ErrNotFound) {
				return nil, nil
			}
			return nil, err
		}
		if messageType == dhcpv4.MessageDecline {
			if !validDHCPv4ClientMessageOptions(request.Packet.Options, messageType) {
				return nil, nil
			}
			if !isDHCPv4ZeroAddress(request.Packet.CIAddr) || len(request.Packet.Options[dhcpv4.OptionRequestedAddress]) != 4 {
				return nil, nil
			}
			selected, ok := request.Packet.Options[dhcpv4.OptionServerIdentifier]
			if !ok || len(selected) != 4 || !net.IP(selected).Equal(net.IP(serverID.AsSlice())) {
				return nil, nil
			}
			address, ok := netip.AddrFromSlice(request.Packet.Options[dhcpv4.OptionRequestedAddress])
			if !ok || !address.Is4() || !prefix.Contains(address) || !usableDHCPScopeAddress(prefix, address) {
				return nil, nil
			}
			_, err := s.store.DeclineOrgDHCPAddress(ctx, assignment.OrgID, assignment.ScopeID,
				clientIdentifier, address.String(), s.now())
			return nil, err
		}
		if messageType == dhcpv4.MessageDiscover {
			lease, err := s.AllocateOrgDHCPLeaseWithHostname(ctx, assignment.OrgID, assignment.ScopeID, clientIdentifier, assignment.LeaseSeconds, "offered", clientHostname)
			if err != nil {
				if errors.Is(err, ErrConflict) {
					return nil, nil
				}
				return nil, err
			}
			reply := dhcpv4LeaseReply(2, lease.Address, serverID, assignment.LeaseSeconds, prefix)
			appendOrgDHCPv4ClientOptions(reply.Options, clientOptions)
			if err := appendOrgDHCPv4FQDN(reply, clientFQDN, scope); err != nil {
				return nil, err
			}
			if hasPXEArchitecture {
				if err := s.appendOrgDHCPv4PXEOptions(ctx, reply, scope, architectures, serverID, isIPXE); err != nil {
					return nil, err
				}
			}
			appendOrgDHCPv4RelayAgentInformation(reply, request)
			return reply, nil
		}
		if selected, ok := request.Packet.Options[dhcpv4.OptionServerIdentifier]; ok {
			if len(selected) != 4 {
				return nil, nil
			}
			if !net.IP(selected).Equal(net.IP(serverID.AsSlice())) {
				return nil, nil
			}
			if !isDHCPv4ZeroAddress(request.Packet.CIAddr) || len(request.Packet.Options[dhcpv4.OptionRequestedAddress]) != 4 {
				return nil, nil
			}
		}
		requested, ok := requestedDHCPv4Address(request.Packet)
		if !ok {
			return nil, nil
		}
		lease, err := s.AllocateOrgDHCPLeaseAtAddressWithHostname(ctx, assignment.OrgID, assignment.ScopeID,
			clientIdentifier, requested, assignment.LeaseSeconds, "active", clientHostname)
		if err != nil {
			if errors.Is(err, ErrConflict) {
				reply := dhcpv4LeaseReply(6, "", serverID, 0, prefix)
				appendOrgDHCPv4RelayAgentInformation(reply, request)
				return reply, nil
			}
			return nil, err
		}
		reply := dhcpv4LeaseReply(5, lease.Address, serverID, assignment.LeaseSeconds, prefix)
		appendOrgDHCPv4ClientOptions(reply.Options, clientOptions)
		if err := appendOrgDHCPv4FQDN(reply, clientFQDN, scope); err != nil {
			return nil, err
		}
		if hasPXEArchitecture {
			if err := s.appendOrgDHCPv4PXEOptions(ctx, reply, scope, architectures, serverID, isIPXE); err != nil {
				return nil, err
			}
		}
		appendOrgDHCPv4RelayAgentInformation(reply, request)
		return reply, nil
	}
}

func appendOrgDHCPv4RelayAgentInformation(reply *dhcpv4.Packet, request dhcpv4.Request) {
	if reply == nil {
		return
	}
	information, ok := request.Packet.Options[dhcpv4.OptionRelayAgentInformation]
	if !ok {
		return
	}
	if reply.Options == nil {
		reply.Options = make(map[byte][]byte, 1)
	}
	reply.Options[dhcpv4.OptionRelayAgentInformation] = append([]byte(nil), information...)
}

func (s *Service) appendOrgDHCPv4PXEOptions(ctx context.Context, reply *dhcpv4.Packet, scope store.OrgDHCPScope,
	architectures []uint16, serverAddress netip.Addr, isIPXE bool) error {
	if scope.BootProfileID == nil {
		return nil
	}
	profile, err := s.store.OrgBootProfile(ctx, scope.OrgID, *scope.BootProfileID)
	if err != nil {
		return mapStoreErr(err)
	}
	if !orgPXEProfileMatches(profile, architectures) {
		return nil
	}
	bootPath, ok := OrgPXEBootPath(profile)
	if !ok {
		return nil
	}
	if isIPXE {
		if _, hasWindowsISO := OrgPXEWindowsISOAssetID(profile.BootSelection); hasWindowsISO {
			if s.buildURL == nil {
				return nil
			}
			scriptURL := s.buildURL(fmt.Sprintf("/pxeboot/%d/windows.ipxe", profile.ID))
			if scriptURL == "" {
				return nil
			}
			reply.SIAddr = append(net.IP(nil), serverAddress.AsSlice()...)
			reply.Options[dhcpv4.OptionBootfileName] = []byte(scriptURL)
			return nil
		}
	}
	requestPath, ok := OrgPXETFTPPath(profile.ID, bootPath)
	if !ok {
		return nil
	}
	reply.SIAddr = append(net.IP(nil), serverAddress.AsSlice()...)
	reply.Options[dhcpv4.OptionBootfileName] = []byte(requestPath)
	return nil
}

func requestedDHCPv4Address(packet dhcpv4.Packet) (netip.Addr, bool) {
	if !isDHCPv4ZeroAddress(packet.CIAddr) {
		if len(packet.Options[dhcpv4.OptionRequestedAddress]) != 0 {
			return netip.Addr{}, false
		}
		address, ok := netip.AddrFromSlice(packet.CIAddr)
		return address.Unmap(), ok && address.Is4()
	}
	value, ok := packet.Options[dhcpv4.OptionRequestedAddress]
	if !ok || len(value) != 4 {
		return netip.Addr{}, false
	}
	address, ok := netip.AddrFromSlice(value)
	return address.Unmap(), ok && address.Is4()
}

func isDHCPv4ZeroAddress(address net.IP) bool {
	ipv4 := address.To4()
	return ipv4 == nil || ipv4.Equal(net.IPv4zero)
}

func validDHCPv4ClientMessageOptions(options map[byte][]byte, messageType byte) bool {
	allowed := map[byte]struct{}{
		dhcpv4.OptionMessageType: {}, dhcpv4.OptionServerIdentifier: {},
		dhcpv4.OptionMessage: {}, dhcpv4.OptionClientID: {}, dhcpv4.OptionOverload: {},
	}
	if messageType == dhcpv4.MessageDecline {
		allowed[dhcpv4.OptionRequestedAddress] = struct{}{}
	}
	for option := range options {
		if _, ok := allowed[option]; !ok {
			return false
		}
	}
	return true
}

func dhcpv4LeaseReply(messageType byte, address string, serverID netip.Addr, leaseSeconds uint32, prefix netip.Prefix) *dhcpv4.Packet {
	options := map[byte][]byte{
		dhcpv4.OptionMessageType:      {messageType},
		dhcpv4.OptionServerIdentifier: serverID.AsSlice(),
	}
	packet := &dhcpv4.Packet{Options: options}
	if messageType == dhcpv4.MessageNak {
		return packet
	}
	packet.YIAddr = net.ParseIP(address).To4()
	leaseTime := make([]byte, 4)
	binary.BigEndian.PutUint32(leaseTime, leaseSeconds)
	options[dhcpv4.OptionIPAddressLeaseTime] = leaseTime
	options[dhcpv4.OptionSubnetMask] = []byte(net.CIDRMask(prefix.Bits(), 32))
	return packet
}

func dhcpv4InformReply(serverID netip.Addr, prefix netip.Prefix) *dhcpv4.Packet {
	return &dhcpv4.Packet{
		Options: map[byte][]byte{
			dhcpv4.OptionMessageType:      {dhcpv4.MessageAck},
			dhcpv4.OptionServerIdentifier: serverID.AsSlice(),
			dhcpv4.OptionSubnetMask:       []byte(net.CIDRMask(prefix.Bits(), 32)),
		},
	}
}
