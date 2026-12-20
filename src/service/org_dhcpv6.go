package service

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/webappsgo/redxt/src/dhcpv6"
	"github.com/webappsgo/redxt/src/server/store"
)

const (
	dhcpv6OptionStatusCode   uint16 = 13
	dhcpv6OptionIATA         uint16 = 4
	dhcpv6OptionIAPD         uint16 = 25
	dhcpv6StatusSuccess      uint16 = 0
	dhcpv6StatusNoAddrsAvail uint16 = 2
	dhcpv6StatusNoBinding    uint16 = 3
	dhcpv6StatusNotOnLink    uint16 = 4
)

// OrgDHCPv6Assignment identifies the authorized scope and server identity for
// one packet. The resolver must use explicit interface or relay assignment data.
type OrgDHCPv6Assignment struct {
	OrgID          int64
	ScopeID        int64
	ServerDUID     []byte
	ServerAddress  netip.Addr
	LeaseSeconds   uint32
	RelayAgentID   string
	RelaySiteID    string
	RelayInterface string
}

func validateOrgDHCPv6Relay(request dhcpv6.Request, assignment OrgDHCPv6Assignment) bool {
	if len(request.RelayChain) == 0 {
		return assignment.RelayAgentID == "" && assignment.RelaySiteID == "" && assignment.RelayInterface == ""
	}
	if assignment.RelayAgentID == "" || assignment.RelaySiteID == "" || assignment.RelayInterface == "" {
		return false
	}
	expected := dhcpv6.RelayInterfaceID{
		AgentID: assignment.RelayAgentID, ScopeID: assignment.ScopeID,
		SiteID: assignment.RelaySiteID, InterfaceName: assignment.RelayInterface,
	}
	matches := 0
	for _, relay := range request.RelayChain {
		for _, option := range relay.Options {
			if option.Code != dhcpv6.OptionInterfaceID {
				continue
			}
			identity, err := dhcpv6.ParseRelayInterfaceID(option.Data)
			if err != nil || identity.AgentID != assignment.RelayAgentID {
				continue
			}
			if identity != expected {
				return false
			}
			matches++
		}
	}
	return matches == 1
}

// OrgDHCPv6ScopeResolver maps a packet to an explicitly assigned IPv6 scope.
// For relayed packets it returns the authorized agent, site, and interface so
// the handler can verify the scope-bound Interface-ID in the relay chain.
type OrgDHCPv6ScopeResolver func(context.Context, dhcpv6.Request) (OrgDHCPv6Assignment, error)

// OrgDHCPv6PacketHandler serves direct IA_NA exchanges for organization-owned
// IPv6 scopes.
func (s *Service) OrgDHCPv6PacketHandler(resolve OrgDHCPv6ScopeResolver) dhcpv6.PacketHandler {
	return func(ctx context.Context, request dhcpv6.Request) (*dhcpv6.Packet, error) {
		if request.Packet.MessageType == dhcpv6.MessageRelayReply {
			return nil, nil
		}
		packet, relayChain, err := dhcpv6.UnwrapRelayForward(request.Packet)
		if err != nil {
			return nil, nil
		}
		request.Packet = packet
		request.RelayChain = relayChain
		architectures, hasPXEArchitecture, err := dhcpv6.PXEArchitectureTypes(request.Packet.Options)
		if err != nil {
			return nil, nil
		}
		isIPXE, err := dhcpv6.HasIPXEUserClass(request.Packet.Options)
		if err != nil {
			return nil, nil
		}
		finish := func(response *dhcpv6.Packet, responseErr error) (*dhcpv6.Packet, error) {
			if responseErr != nil || response == nil || len(request.RelayChain) == 0 {
				return response, responseErr
			}
			response.TransactionID = request.Packet.TransactionID
			relayReply, err := dhcpv6.WrapRelayReply(request.RelayChain, *response)
			if err != nil {
				return nil, err
			}
			return &relayReply, nil
		}
		messageType := request.Packet.MessageType
		if messageType != dhcpv6.MessageSolicit && messageType != dhcpv6.MessageRequest &&
			messageType != dhcpv6.MessageRelease && messageType != dhcpv6.MessageDecline &&
			messageType != dhcpv6.MessageConfirm && messageType != dhcpv6.MessageRenew &&
			messageType != dhcpv6.MessageRebind && messageType != dhcpv6.MessageInformation {
			return nil, nil
		}
		clientHostname, clientFQDN, err := parseOrgDHCPv6ClientFQDN(request.Packet.Options, messageType)
		if err != nil {
			return nil, nil
		}
		if resolve == nil {
			return nil, errors.New("service: DHCPv6 scope resolver is required")
		}
		assignment, err := resolve(ctx, request)
		if err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrConflict) {
				return nil, nil
			}
			return nil, err
		}
		if !validateOrgDHCPv6Relay(request, assignment) {
			return nil, nil
		}
		var clientDUID []byte
		if hasOrgDHCPv6Option(request.Packet.Options, dhcpv6.OptionClientID) {
			clientDUID, err = request.Packet.DUID(dhcpv6.OptionClientID)
			if err != nil {
				return nil, nil
			}
		} else if messageType != dhcpv6.MessageInformation {
			return nil, nil
		}
		if len(assignment.ServerDUID) < dhcpv6.MinDUIDLength || len(assignment.ServerDUID) > dhcpv6.MaxDUIDLength ||
			assignment.OrgID < 1 || assignment.ScopeID < 1 ||
			((messageType == dhcpv6.MessageSolicit || messageType == dhcpv6.MessageRequest ||
				messageType == dhcpv6.MessageRenew || messageType == dhcpv6.MessageRebind) && assignment.LeaseSeconds == 0) {
			return nil, errors.New("service: DHCPv6 assignment is invalid")
		}
		serverDUID, serverErr := request.Packet.DUID(dhcpv6.OptionServerID)
		if messageType == dhcpv6.MessageConfirm {
			if hasOrgDHCPv6Option(request.Packet.Options, dhcpv6.OptionServerID) {
				return nil, nil
			}
		} else if messageType == dhcpv6.MessageRebind {
			if hasOrgDHCPv6Option(request.Packet.Options, dhcpv6.OptionServerID) {
				return nil, nil
			}
		} else if messageType == dhcpv6.MessageInformation {
			if serverErr == nil && string(serverDUID) != string(assignment.ServerDUID) {
				return nil, nil
			}
			if serverErr != nil && hasOrgDHCPv6Option(request.Packet.Options, dhcpv6.OptionServerID) {
				return nil, nil
			}
			for _, option := range request.Packet.Options {
				if option.Code == dhcpv6.OptionIANA || option.Code == dhcpv6OptionIATA || option.Code == dhcpv6OptionIAPD {
					return nil, nil
				}
			}
		} else if messageType != dhcpv6.MessageSolicit {
			if serverErr != nil || string(serverDUID) != string(assignment.ServerDUID) {
				return nil, nil
			}
		} else if serverErr == nil && string(serverDUID) != string(assignment.ServerDUID) {
			return nil, nil
		}
		scope, err := s.store.OrgDHCPScope(ctx, assignment.OrgID, assignment.ScopeID)
		if err != nil {
			return nil, mapStoreErr(err)
		}
		if scope.Family != "ipv6" {
			return nil, errors.New("service: DHCPv6 assignment references a non-IPv6 scope")
		}
		clientOptions, err := decodeOrgDHCPClientOptions(scope.ClientOptions, "ipv6")
		if err != nil {
			return nil, errors.New("service: DHCPv6 scope client options are invalid")
		}
		if messageType == dhcpv6.MessageConfirm {
			if !scope.Enabled {
				return nil, nil
			}
			return finish(confirmOrgDHCPv6Addresses(request.Packet, scope, assignment.ServerDUID, clientDUID))
		}
		if messageType == dhcpv6.MessageInformation {
			response := &dhcpv6.Packet{MessageType: dhcpv6.MessageReply, Options: []dhcpv6.Option{
				{Code: dhcpv6.OptionServerID, Data: append([]byte(nil), assignment.ServerDUID...)},
			}}
			if clientDUID != nil {
				response.Options = append(response.Options, dhcpv6.Option{Code: dhcpv6.OptionClientID, Data: clientDUID})
			}
			appendOrgDHCPv6ClientOptions(&response.Options, clientOptions)
			if hasPXEArchitecture {
				if err := s.appendOrgDHCPv6PXEOption(ctx, response, scope, architectures, assignment.ServerAddress, isIPXE); err != nil {
					return nil, err
				}
			}
			return finish(response, nil)
		}
		responseType := dhcpv6.MessageAdvertise
		if messageType != dhcpv6.MessageSolicit {
			responseType = dhcpv6.MessageReply
		}
		response := &dhcpv6.Packet{MessageType: responseType, Options: []dhcpv6.Option{
			{Code: dhcpv6.OptionServerID, Data: append([]byte(nil), assignment.ServerDUID...)},
			{Code: dhcpv6.OptionClientID, Data: clientDUID},
		}}
		leaseState := "offered"
		if messageType == dhcpv6.MessageRequest {
			leaseState = "active"
		}
		if messageType == dhcpv6.MessageRelease || messageType == dhcpv6.MessageDecline {
			return finish(s.processOrgDHCPv6ReleaseOrDecline(ctx, request.Packet, response, assignment, clientDUID, messageType))
		}
		if messageType == dhcpv6.MessageRenew || messageType == dhcpv6.MessageRebind {
			response, err := s.processOrgDHCPv6RenewOrRebind(ctx, request.Packet, response, assignment, clientDUID, scope, clientHostname)
			if err == nil && response != nil {
				appendOrgDHCPv6ClientOptions(&response.Options, clientOptions)
				if dhcpv6OptionRequested(request.Packet.Options, dhcpv6.OptionClientFQDN) {
					if err := appendOrgDHCPv6FQDN(response, clientFQDN, scope); err != nil {
						return nil, err
					}
				}
			}
			return finish(response, err)
		}
		seenIAIDs := make(map[uint32]struct{})
		for _, option := range request.Packet.Options {
			if option.Code != dhcpv6.OptionIANA {
				continue
			}
			association, parseErr := dhcpv6.ParseIdentityAssociation(option.Data)
			if parseErr != nil {
				return nil, nil
			}
			if _, exists := seenIAIDs[association.IAID]; exists {
				return nil, nil
			}
			seenIAIDs[association.IAID] = struct{}{}
			clientIdentifier, idErr := association.ClientIdentifier(clientDUID)
			if idErr != nil {
				return nil, nil
			}
			lease, allocationErr := s.AllocateOrgDHCPLeaseWithHostname(ctx, assignment.OrgID, assignment.ScopeID,
				clientIdentifier, assignment.LeaseSeconds, leaseState, clientHostname)
			iaOptions := []dhcpv6.Option{}
			if allocationErr == nil {
				address, parseAddressErr := netip.ParseAddr(lease.Address)
				if parseAddressErr != nil || !address.Is6() || address.Is4In6() {
					return nil, fmt.Errorf("service: DHCPv6 allocator returned invalid address %q", lease.Address)
				}
				addressOption, marshalErr := dhcpv6.MarshalIAAddress(dhcpv6.IAAddress{
					Address: address, PreferredLifetime: assignment.LeaseSeconds,
					ValidLifetime: assignment.LeaseSeconds,
				})
				if marshalErr != nil {
					return nil, marshalErr
				}
				iaOptions = append(iaOptions, dhcpv6.Option{Code: dhcpv6.OptionIAAddress, Data: addressOption})
			} else if errors.Is(allocationErr, ErrConflict) {
				status := make([]byte, 2)
				binary.BigEndian.PutUint16(status, dhcpv6StatusNoAddrsAvail)
				iaOptions = append(iaOptions, dhcpv6.Option{Code: dhcpv6OptionStatusCode, Data: status})
			} else {
				return nil, allocationErr
			}
			association.Options = iaOptions
			association.T1 = assignment.LeaseSeconds / 2
			association.T2 = assignment.LeaseSeconds * 4 / 5
			encoded, marshalErr := dhcpv6.MarshalIdentityAssociation(association)
			if marshalErr != nil {
				return nil, marshalErr
			}
			response.Options = append(response.Options, dhcpv6.Option{Code: dhcpv6.OptionIANA, Data: encoded})
		}
		appendOrgDHCPv6ClientOptions(&response.Options, clientOptions)
		if dhcpv6OptionRequested(request.Packet.Options, dhcpv6.OptionClientFQDN) {
			if err := appendOrgDHCPv6FQDN(response, clientFQDN, scope); err != nil {
				return nil, err
			}
		}
		if hasPXEArchitecture {
			if err := s.appendOrgDHCPv6PXEOption(ctx, response, scope, architectures, assignment.ServerAddress, isIPXE); err != nil {
				return nil, err
			}
		}
		return finish(response, nil)
	}
}

func (s *Service) appendOrgDHCPv6PXEOption(ctx context.Context, reply *dhcpv6.Packet, scope store.OrgDHCPScope,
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
			reply.Options = append(reply.Options, dhcpv6.Option{Code: dhcpv6.OptionBootfileURL, Data: []byte(scriptURL)})
			return nil
		}
	}
	requestPath, ok := OrgPXETFTPPath(profile.ID, bootPath)
	if !ok {
		return nil
	}
	bootURL, ok := orgPXEBootURL(serverAddress, requestPath)
	if !ok {
		return nil
	}
	reply.Options = append(reply.Options, dhcpv6.Option{Code: dhcpv6.OptionBootfileURL, Data: []byte(bootURL)})
	return nil
}

func (s *Service) processOrgDHCPv6RenewOrRebind(ctx context.Context, request dhcpv6.Packet, response *dhcpv6.Packet, assignment OrgDHCPv6Assignment, clientDUID []byte, scope store.OrgDHCPScope, hostname string) (*dhcpv6.Packet, error) {
	prefix, err := netip.ParsePrefix(scope.Subnet)
	if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		return nil, errors.New("service: DHCPv6 scope has an invalid prefix")
	}
	leases, err := s.orgDHCPLeasesForAllocation(ctx, assignment.OrgID, assignment.ScopeID)
	if err != nil {
		return nil, err
	}
	now := s.clock().UTC()
	seenIAIDs := make(map[uint32]struct{})
	for _, option := range request.Options {
		if option.Code != dhcpv6.OptionIANA {
			continue
		}
		association, err := dhcpv6.ParseIdentityAssociation(option.Data)
		if err != nil {
			return nil, nil
		}
		if _, exists := seenIAIDs[association.IAID]; exists {
			return nil, nil
		}
		seenIAIDs[association.IAID] = struct{}{}
		clientIdentifier, err := association.ClientIdentifier(clientDUID)
		if err != nil {
			return nil, nil
		}
		iaOptions := make([]dhcpv6.Option, 0, 1)
		foundBinding := false
		for _, iaOption := range association.Options {
			if iaOption.Code != dhcpv6.OptionIAAddress {
				continue
			}
			requested, err := dhcpv6.ParseIAAddress(iaOption.Data)
			if err != nil || !requested.Address.Is6() || requested.Address.Is4In6() {
				return nil, nil
			}
			for _, lease := range leases {
				if lease.ClientIdentifier != clientIdentifier || lease.Address != requested.Address.String() ||
					(lease.State != "active" && lease.State != "renewing" && lease.State != "rebinding") ||
					(lease.ExpiresAt != nil && !lease.ExpiresAt.After(now)) {
					continue
				}
				foundBinding = true
				address := requested.Address
				lifetime := assignment.LeaseSeconds
				if !prefix.Contains(address) {
					lifetime = 0
				} else {
					if _, err = s.AllocateOrgDHCPLeaseAtAddressWithHostname(ctx, assignment.OrgID, assignment.ScopeID,
						clientIdentifier, address, assignment.LeaseSeconds, "active", hostname); err != nil {
						if errors.Is(err, ErrConflict) {
							lifetime = 0
						} else {
							return nil, err
						}
					}
				}
				encoded, err := dhcpv6.MarshalIAAddress(dhcpv6.IAAddress{
					Address: address, PreferredLifetime: lifetime, ValidLifetime: lifetime,
				})
				if err != nil {
					return nil, err
				}
				iaOptions = append(iaOptions, dhcpv6.Option{Code: dhcpv6.OptionIAAddress, Data: encoded})
				break
			}
		}
		if !foundBinding {
			status := make([]byte, 2)
			binary.BigEndian.PutUint16(status, dhcpv6StatusNoBinding)
			iaOptions = append(iaOptions, dhcpv6.Option{Code: dhcpv6OptionStatusCode, Data: status})
		}
		association.Options = iaOptions
		association.T1 = assignment.LeaseSeconds / 2
		association.T2 = assignment.LeaseSeconds * 4 / 5
		encoded, err := dhcpv6.MarshalIdentityAssociation(association)
		if err != nil {
			return nil, err
		}
		response.Options = append(response.Options, dhcpv6.Option{Code: dhcpv6.OptionIANA, Data: encoded})
	}
	return response, nil
}

func hasOrgDHCPv6Option(options []dhcpv6.Option, code uint16) bool {
	for _, option := range options {
		if option.Code == code {
			return true
		}
	}
	return false
}

func confirmOrgDHCPv6Addresses(request dhcpv6.Packet, scope store.OrgDHCPScope, serverDUID, clientDUID []byte) (*dhcpv6.Packet, error) {
	prefix, err := netip.ParsePrefix(scope.Subnet)
	if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		return nil, errors.New("service: DHCPv6 scope has an invalid prefix")
	}
	addresses := 0
	statusCode := dhcpv6StatusSuccess
	seenIAIDs := make(map[uint32]struct{})
	for _, option := range request.Options {
		if option.Code != dhcpv6.OptionIANA {
			continue
		}
		association, err := dhcpv6.ParseIdentityAssociation(option.Data)
		if err != nil {
			return nil, nil
		}
		if _, exists := seenIAIDs[association.IAID]; exists {
			return nil, nil
		}
		seenIAIDs[association.IAID] = struct{}{}
		for _, iaOption := range association.Options {
			if iaOption.Code != dhcpv6.OptionIAAddress {
				continue
			}
			iaAddress, err := dhcpv6.ParseIAAddress(iaOption.Data)
			if err != nil || !iaAddress.Address.Is6() || iaAddress.Address.Is4In6() {
				return nil, nil
			}
			addresses++
			if !prefix.Contains(iaAddress.Address) {
				statusCode = dhcpv6StatusNotOnLink
			}
		}
	}
	if addresses == 0 {
		return nil, nil
	}
	status := make([]byte, 2)
	binary.BigEndian.PutUint16(status, uint16(statusCode))
	return &dhcpv6.Packet{MessageType: dhcpv6.MessageReply, Options: []dhcpv6.Option{
		{Code: dhcpv6.OptionServerID, Data: append([]byte(nil), serverDUID...)},
		{Code: dhcpv6.OptionClientID, Data: append([]byte(nil), clientDUID...)},
		{Code: dhcpv6OptionStatusCode, Data: status},
	}}, nil
}

func (s *Service) processOrgDHCPv6ReleaseOrDecline(ctx context.Context, request dhcpv6.Packet, response *dhcpv6.Packet, assignment OrgDHCPv6Assignment, clientDUID []byte, messageType byte) (*dhcpv6.Packet, error) {
	seenIAIDs := make(map[uint32]struct{})
	for _, option := range request.Options {
		if option.Code != dhcpv6.OptionIANA {
			continue
		}
		association, err := dhcpv6.ParseIdentityAssociation(option.Data)
		if err != nil {
			return nil, nil
		}
		if _, exists := seenIAIDs[association.IAID]; exists {
			return nil, nil
		}
		seenIAIDs[association.IAID] = struct{}{}
		clientIdentifier, err := association.ClientIdentifier(clientDUID)
		if err != nil {
			return nil, nil
		}
		foundBinding := false
		for _, iaOption := range association.Options {
			if iaOption.Code != dhcpv6.OptionIAAddress {
				continue
			}
			iaAddress, err := dhcpv6.ParseIAAddress(iaOption.Data)
			if err != nil || !iaAddress.Address.Is6() || iaAddress.Address.Is4In6() {
				return nil, nil
			}
			var lease store.OrgDHCPLease
			if messageType == dhcpv6.MessageRelease {
				lease, err = s.store.ReleaseOrgDHCPLeaseForClient(ctx, assignment.OrgID, assignment.ScopeID,
					clientIdentifier, iaAddress.Address.String(), s.now())
			} else {
				lease, err = s.store.DeclineOrgDHCPLeaseForClient(ctx, assignment.OrgID, assignment.ScopeID,
					clientIdentifier, iaAddress.Address.String(), s.now())
			}
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if lease.ClientIdentifier == clientIdentifier && lease.Address == iaAddress.Address.String() {
				foundBinding = true
			}
		}
		if !foundBinding {
			status := make([]byte, 2)
			binary.BigEndian.PutUint16(status, dhcpv6StatusNoBinding)
			iaStatus := dhcpv6.IdentityAssociation{IAID: association.IAID, Options: []dhcpv6.Option{{Code: dhcpv6OptionStatusCode, Data: status}}}
			encoded, err := dhcpv6.MarshalIdentityAssociation(iaStatus)
			if err != nil {
				return nil, err
			}
			response.Options = append(response.Options, dhcpv6.Option{Code: dhcpv6.OptionIANA, Data: encoded})
		}
	}
	status := make([]byte, 2)
	binary.BigEndian.PutUint16(status, dhcpv6StatusSuccess)
	response.Options = append(response.Options, dhcpv6.Option{Code: dhcpv6OptionStatusCode, Data: status})
	return response, nil
}
