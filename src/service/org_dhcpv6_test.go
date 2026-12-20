package service

import (
	"context"
	"encoding/json"
	"net/netip"
	"strconv"
	"testing"

	"github.com/webappsgo/redxt/src/dhcpname"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

func TestOrgDHCPv6PacketHandlerAllocatesIA_NAForSolicitAndRequest(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "dhcpv6-handler-owner")
	org := newOrg(t, svc, owner.ID, "dhcpv6-handler-org")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatal(err)
	}
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv6", Subnet: "2001:db8:2::/64", PoolStart: "2001:db8:2::10", PoolEnd: "2001:db8:2::20",
		DNSUpdatePolicy: json.RawMessage(`{"enabled":true,"forward_zone_id":` + strconv.FormatInt(zone.ID, 10) + `}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	clientDUID := []byte{0, 3, 0x12, 0x34}
	serverDUID := []byte{0, 3, 0x56, 0x78}
	clientFQDN := []byte{dhcpname.FlagServer, 4, 'n', 'o', 'd', 'e', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0}
	identity := dhcpv6.IdentityAssociation{IAID: 0x01020304}
	ia, err := dhcpv6.MarshalIdentityAssociation(identity)
	if err != nil {
		t.Fatal(err)
	}
	resolver := func(context.Context, dhcpv6.Request) (OrgDHCPv6Assignment, error) {
		return OrgDHCPv6Assignment{OrgID: org.ID, ScopeID: scope.ID, ServerDUID: serverDUID, LeaseSeconds: 3600}, nil
	}
	handler := svc.OrgDHCPv6PacketHandler(resolver)
	solicit := dhcpv6.Request{Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageSolicit, TransactionID: 0x123456,
		Options: []dhcpv6.Option{
			{Code: dhcpv6.OptionClientID, Data: clientDUID},
			{Code: dhcpv6.OptionRequest, Data: []byte{0, byte(dhcpv6.OptionClientFQDN)}},
			{Code: dhcpv6.OptionClientFQDN, Data: clientFQDN},
			{Code: dhcpv6.OptionIANA, Data: ia},
		},
	}}
	advertise, err := handler(ctx, solicit)
	if err != nil {
		t.Fatalf("Solicit: %v", err)
	}
	if advertise == nil || advertise.MessageType != dhcpv6.MessageAdvertise {
		t.Fatalf("Solicit response = %#v, want Advertise", advertise)
	}
	if !hasDHCPv6Option(advertise.Options, dhcpv6.OptionClientID, clientDUID) ||
		!hasDHCPv6Option(advertise.Options, dhcpv6.OptionServerID, serverDUID) {
		t.Fatalf("Advertise identifiers = %#v", advertise.Options)
	}
	advertiseFQDN, err := dhcpname.ParseDHCPv6FQDN(findDHCPv6Option(advertise.Options, dhcpv6.OptionClientFQDN))
	if err != nil || advertiseFQDN.Name != "node.example.test." ||
		advertiseFQDN.Flags != dhcpname.FlagServer {
		t.Fatalf("Advertise Client FQDN = %#v, error %v", advertiseFQDN, err)
	}
	var offeredIA dhcpv6.IdentityAssociation
	for _, option := range advertise.Options {
		if option.Code == dhcpv6.OptionIANA {
			offeredIA, err = dhcpv6.ParseIdentityAssociation(option.Data)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if offeredIA.IAID != identity.IAID || len(offeredIA.Options) != 1 || offeredIA.Options[0].Code != dhcpv6.OptionIAAddress {
		t.Fatalf("Advertise IA_NA = %#v", offeredIA)
	}
	offeredAddress, err := dhcpv6.ParseIAAddress(offeredIA.Options[0].Data)
	if err != nil || offeredAddress.Address != netip.MustParseAddr("2001:db8:2::10") || offeredAddress.ValidLifetime != 3600 {
		t.Fatalf("Advertised IAADDR = %#v, error %v", offeredAddress, err)
	}

	request := dhcpv6.Request{Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageRequest, TransactionID: 0x654321,
		Options: []dhcpv6.Option{
			{Code: dhcpv6.OptionClientID, Data: clientDUID},
			{Code: dhcpv6.OptionServerID, Data: serverDUID},
			{Code: dhcpv6.OptionRequest, Data: []byte{0, byte(dhcpv6.OptionClientFQDN)}},
			{Code: dhcpv6.OptionClientFQDN, Data: clientFQDN},
			{Code: dhcpv6.OptionIANA, Data: ia},
		},
	}}
	reply, err := handler(ctx, request)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	if reply == nil || reply.MessageType != dhcpv6.MessageReply {
		t.Fatalf("Request response = %#v, want Reply", reply)
	}
	replyFQDN, err := dhcpname.ParseDHCPv6FQDN(findDHCPv6Option(reply.Options, dhcpv6.OptionClientFQDN))
	if err != nil || replyFQDN.Flags != dhcpname.FlagServer {
		t.Fatalf("Reply Client FQDN = %#v, error %v", replyFQDN, err)
	}
	foreignRequest := request
	foreignRequest.Packet = dhcpv6.Packet{
		MessageType: dhcpv6.MessageRequest,
		Options: []dhcpv6.Option{
			{Code: dhcpv6.OptionClientID, Data: clientDUID},
			{Code: dhcpv6.OptionServerID, Data: []byte{0, 3, 0xaa, 0xbb}},
			{Code: dhcpv6.OptionIANA, Data: ia},
		},
	}
	if ignored, err := handler(ctx, foreignRequest); err != nil || ignored != nil {
		t.Fatalf("Request for a foreign server = %#v, %v; want ignored", ignored, err)
	}
	duplicateIARequest := request
	duplicateIARequest.Packet = dhcpv6.Packet{
		MessageType: dhcpv6.MessageRequest,
		Options: []dhcpv6.Option{
			{Code: dhcpv6.OptionClientID, Data: clientDUID},
			{Code: dhcpv6.OptionServerID, Data: serverDUID},
			{Code: dhcpv6.OptionIANA, Data: ia},
			{Code: dhcpv6.OptionIANA, Data: ia},
		},
	}
	if ignored, err := handler(ctx, duplicateIARequest); err != nil || ignored != nil {
		t.Fatalf("Request with duplicate IAID = %#v, %v; want ignored", ignored, err)
	}
	leases, total, err := svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "active", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 || leases[0].Address != offeredAddress.Address.String() || leases[0].Hostname != "node.example.test" {
		t.Fatalf("active DHCPv6 leases = %#v, total %d, error %v", leases, total, err)
	}
	zoneRecords, err := svc.store.ListZoneRecords(ctx, org.ID, zone.ID)
	if err != nil {
		t.Fatal(err)
	}
	var forwardUpdated bool
	for _, record := range zoneRecords {
		if record.Name == "node.example.test." && record.Type == "AAAA" && record.RData == offeredAddress.Address.String() {
			forwardUpdated = true
		}
	}
	if !forwardUpdated {
		t.Fatalf("DNS records = %#v; want the lease AAAA record", zoneRecords)
	}

	addressOption, err := dhcpv6.MarshalIAAddress(dhcpv6.IAAddress{
		Address: offeredAddress.Address, PreferredLifetime: 3600, ValidLifetime: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	leaseAssociation, err := dhcpv6.MarshalIdentityAssociation(dhcpv6.IdentityAssociation{
		IAID: identity.IAID, Options: []dhcpv6.Option{{Code: dhcpv6.OptionIAAddress, Data: addressOption}},
	})
	if err != nil {
		t.Fatal(err)
	}
	renewRequest := dhcpv6.Request{Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageRenew,
		Options: []dhcpv6.Option{
			{Code: dhcpv6.OptionClientID, Data: clientDUID},
			{Code: dhcpv6.OptionServerID, Data: serverDUID},
			{Code: dhcpv6.OptionIANA, Data: leaseAssociation},
		},
	}}
	renewReply, err := handler(ctx, renewRequest)
	if err != nil || renewReply == nil || renewReply.MessageType != dhcpv6.MessageReply {
		t.Fatalf("Renew response = %#v, error %v", renewReply, err)
	}
	renewedIA, err := dhcpv6.ParseIdentityAssociation(findDHCPv6Option(renewReply.Options, dhcpv6.OptionIANA))
	if err != nil || len(renewedIA.Options) != 1 || renewedIA.Options[0].Code != dhcpv6.OptionIAAddress {
		t.Fatalf("Renew IA_NA = %#v, error %v", renewedIA, err)
	}
	renewedAddress, err := dhcpv6.ParseIAAddress(renewedIA.Options[0].Data)
	if err != nil || renewedAddress.Address != offeredAddress.Address || renewedAddress.ValidLifetime != 3600 {
		t.Fatalf("Renew IAADDR = %#v, error %v", renewedAddress, err)
	}
	rebindRequest := renewRequest
	rebindRequest.Packet.MessageType = dhcpv6.MessageRebind
	rebindRequest.Packet.Options = []dhcpv6.Option{
		{Code: dhcpv6.OptionClientID, Data: clientDUID},
		{Code: dhcpv6.OptionIANA, Data: leaseAssociation},
	}
	if reply, err := handler(ctx, rebindRequest); err != nil || reply == nil || reply.MessageType != dhcpv6.MessageReply {
		t.Fatalf("Rebind response = %#v, error %v", reply, err)
	}
	rebindRequest.Packet.Options = append(rebindRequest.Packet.Options,
		dhcpv6.Option{Code: dhcpv6.OptionServerID, Data: serverDUID})
	if reply, err := handler(ctx, rebindRequest); err != nil || reply != nil {
		t.Fatalf("Rebind with Server Identifier = %#v, %v; want no response", reply, err)
	}
	unknownRenew := renewRequest
	unknownRenew.Packet.Options = []dhcpv6.Option{
		{Code: dhcpv6.OptionClientID, Data: []byte{0, 3, 0xaa, 0xbb}},
		{Code: dhcpv6.OptionServerID, Data: serverDUID},
		{Code: dhcpv6.OptionIANA, Data: leaseAssociation},
	}
	unknownRenewReply, err := handler(ctx, unknownRenew)
	if err != nil || unknownRenewReply == nil || !hasOrgDHCPv6Option(unknownRenewReply.Options, dhcpv6.OptionIANA) {
		t.Fatalf("Renew of unknown binding = %#v, error %v; want Reply with IA status", unknownRenewReply, err)
	}
	unknownRenewIA, err := dhcpv6.ParseIdentityAssociation(findDHCPv6Option(unknownRenewReply.Options, dhcpv6.OptionIANA))
	if err != nil || len(unknownRenewIA.Options) != 1 || unknownRenewIA.Options[0].Code != dhcpv6OptionStatusCode ||
		len(unknownRenewIA.Options[0].Data) != 2 || unknownRenewIA.Options[0].Data[1] != byte(dhcpv6StatusNoBinding) {
		t.Fatalf("unknown Renew IA_NA = %#v, error %v; want NoBinding", unknownRenewIA, err)
	}
	releaseRequest := dhcpv6.Request{Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageRelease,
		Options: []dhcpv6.Option{
			{Code: dhcpv6.OptionClientID, Data: clientDUID},
			{Code: dhcpv6.OptionServerID, Data: serverDUID},
			{Code: dhcpv6.OptionIANA, Data: leaseAssociation},
		},
	}}
	releaseReply, err := handler(ctx, releaseRequest)
	if err != nil || releaseReply == nil || releaseReply.MessageType != dhcpv6.MessageReply {
		t.Fatalf("Release response = %#v, error %v", releaseReply, err)
	}
	released, releasedTotal, err := svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "released", 10, 0)
	if err != nil || releasedTotal != 1 || len(released) != 1 || released[0].Address != offeredAddress.Address.String() {
		t.Fatalf("released DHCPv6 leases = %#v, total %d, error %v", released, releasedTotal, err)
	}
	if reply, err := handler(ctx, request); err != nil || reply == nil || reply.MessageType != dhcpv6.MessageReply {
		t.Fatalf("Request after release = %#v, error %v", reply, err)
	}
	declineRequest := dhcpv6.Request{Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageDecline,
		Options: []dhcpv6.Option{
			{Code: dhcpv6.OptionClientID, Data: clientDUID},
			{Code: dhcpv6.OptionServerID, Data: serverDUID},
			{Code: dhcpv6.OptionIANA, Data: leaseAssociation},
		},
	}}
	if reply, err := handler(ctx, declineRequest); err != nil || reply == nil || reply.MessageType != dhcpv6.MessageReply {
		t.Fatalf("Decline response = %#v, error %v", reply, err)
	}
	declined, declinedTotal, err := svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "declined", 10, 0)
	if err != nil || declinedTotal != 1 || len(declined) != 1 || declined[0].Address != offeredAddress.Address.String() || declined[0].ExpiresAt != nil {
		t.Fatalf("declined DHCPv6 leases = %#v, total %d, error %v", declined, declinedTotal, err)
	}
	unknownAddress, err := dhcpv6.MarshalIAAddress(dhcpv6.IAAddress{Address: netip.MustParseAddr("2001:db8:2::99")})
	if err != nil {
		t.Fatal(err)
	}
	unknownAssociation, err := dhcpv6.MarshalIdentityAssociation(dhcpv6.IdentityAssociation{
		IAID: identity.IAID + 1, Options: []dhcpv6.Option{{Code: dhcpv6.OptionIAAddress, Data: unknownAddress}},
	})
	if err != nil {
		t.Fatal(err)
	}
	declineRequest.Packet.Options[2].Data = unknownAssociation
	if reply, err := handler(ctx, declineRequest); err != nil || reply == nil || reply.MessageType != dhcpv6.MessageReply {
		t.Fatalf("Decline of unknown binding response = %#v, error %v", reply, err)
	}
	leases, total, err = svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "declined", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 {
		t.Fatalf("unknown decline created a lease: %#v, total %d, error %v", leases, total, err)
	}
}

func TestOrgDHCPv6PacketHandlerResolvesAndRepliesThroughRelayPath(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "dhcpv6-relay-owner")
	org := newOrg(t, svc, owner.ID, "dhcpv6-relay-org")
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv6", Subnet: "2001:db8:2::/64", PoolStart: "2001:db8:2::10", PoolEnd: "2001:db8:2::20",
	})
	if err != nil {
		t.Fatal(err)
	}
	clientDUID := []byte{0, 3, 0x12, 0x34}
	serverDUID := []byte{0, 3, 0x56, 0x78}
	clientWire, err := dhcpv6.MarshalPacket(dhcpv6.Packet{MessageType: dhcpv6.MessageSolicit, TransactionID: 0x123456,
		Options: []dhcpv6.Option{{Code: dhcpv6.OptionClientID, Data: clientDUID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	relayIdentity := dhcpv6.RelayInterfaceID{AgentID: "agent-42", ScopeID: scope.ID, SiteID: "isolated-site", InterfaceName: "eth0"}
	expectedInterfaceID, err := dhcpv6.EncodeRelayInterfaceID(relayIdentity)
	if err != nil {
		t.Fatal(err)
	}
	forward := dhcpv6.Packet{
		MessageType: dhcpv6.MessageRelayForward, HopCount: 1,
		LinkAddress: netip.MustParseAddr("2001:db8:2::1"), PeerAddress: netip.MustParseAddr("fe80::99"),
		Options: []dhcpv6.Option{{Code: dhcpv6.OptionInterfaceID, Data: expectedInterfaceID},
			{Code: dhcpv6.OptionRelayMsg, Data: clientWire}},
	}
	handler := svc.OrgDHCPv6PacketHandler(func(_ context.Context, request dhcpv6.Request) (OrgDHCPv6Assignment, error) {
		if request.Packet.MessageType != dhcpv6.MessageSolicit || len(request.RelayChain) != 1 ||
			request.RelayChain[0].LinkAddress != forward.LinkAddress || request.RelayChain[0].PeerAddress != forward.PeerAddress ||
			request.PeerIP != netip.MustParseAddr("2001:db8::10") {
			t.Errorf("scope resolver did not receive relay and peer identity: %#v", request)
		}
		return OrgDHCPv6Assignment{OrgID: org.ID, ScopeID: scope.ID, ServerDUID: serverDUID, LeaseSeconds: 3600,
			RelayAgentID: relayIdentity.AgentID, RelaySiteID: relayIdentity.SiteID, RelayInterface: relayIdentity.InterfaceName}, nil
	})
	reply, err := handler(ctx, dhcpv6.Request{Packet: forward, PeerIP: netip.MustParseAddr("2001:db8::10"), PeerPort: dhcpv6.ServerPort})
	if err != nil || reply == nil || reply.MessageType != dhcpv6.MessageRelayReply || reply.HopCount != forward.HopCount {
		t.Fatalf("relay response = %#v, error %v", reply, err)
	}
	var relayMessage []byte
	var interfaceID []byte
	for _, option := range reply.Options {
		switch option.Code {
		case dhcpv6.OptionRelayMsg:
			relayMessage = option.Data
		case dhcpv6.OptionInterfaceID:
			interfaceID = option.Data
		}
	}
	parsedIdentity, err := dhcpv6.ParseRelayInterfaceID(interfaceID)
	if err != nil || parsedIdentity != relayIdentity {
		t.Fatalf("relay Interface-ID = %+v, %v", parsedIdentity, err)
	}
	innerReply, err := dhcpv6.ParsePacket(relayMessage)
	if err != nil || innerReply.MessageType != dhcpv6.MessageAdvertise || innerReply.TransactionID != 0x123456 ||
		!hasDHCPv6Option(innerReply.Options, dhcpv6.OptionClientID, clientDUID) ||
		!hasDHCPv6Option(innerReply.Options, dhcpv6.OptionServerID, serverDUID) {
		t.Fatalf("client Advertise inside relay response = %#v, error %v", innerReply, err)
	}
}

func hasDHCPv6Option(options []dhcpv6.Option, code uint16, value []byte) bool {
	for _, option := range options {
		if option.Code == code && string(option.Data) == string(value) {
			return true
		}
	}
	return false
}

func TestOrgDHCPv6ConfirmReportsOnLinkStatusWithoutChangingLeases(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "dhcpv6-confirm-owner")
	org := newOrg(t, svc, owner.ID, "dhcpv6-confirm-org")
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv6", Subnet: "2001:db8:3::/64", PoolStart: "2001:db8:3::10", PoolEnd: "2001:db8:3::20",
	})
	if err != nil {
		t.Fatal(err)
	}
	clientDUID := []byte{0, 3, 0x12, 0x34}
	serverDUID := []byte{0, 3, 0x56, 0x78}
	resolver := func(context.Context, dhcpv6.Request) (OrgDHCPv6Assignment, error) {
		return OrgDHCPv6Assignment{OrgID: org.ID, ScopeID: scope.ID, ServerDUID: serverDUID}, nil
	}
	handler := svc.OrgDHCPv6PacketHandler(resolver)
	makeConfirm := func(addresses ...netip.Addr) dhcpv6.Request {
		iaOptions := make([]dhcpv6.Option, 0, len(addresses))
		for _, address := range addresses {
			encoded, marshalErr := dhcpv6.MarshalIAAddress(dhcpv6.IAAddress{Address: address})
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			iaOptions = append(iaOptions, dhcpv6.Option{Code: dhcpv6.OptionIAAddress, Data: encoded})
		}
		ia, marshalErr := dhcpv6.MarshalIdentityAssociation(dhcpv6.IdentityAssociation{IAID: 7, Options: iaOptions})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		return dhcpv6.Request{Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageConfirm, TransactionID: 42,
			Options: []dhcpv6.Option{{Code: dhcpv6.OptionClientID, Data: clientDUID}, {Code: dhcpv6.OptionIANA, Data: ia}},
		}}
	}
	for _, test := range []struct {
		name    string
		address netip.Addr
		status  byte
	}{
		{name: "on link", address: netip.MustParseAddr("2001:db8:3::a"), status: 0},
		{name: "not on link", address: netip.MustParseAddr("2001:db8:4::a"), status: 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			reply, err := handler(ctx, makeConfirm(test.address))
			if err != nil || reply == nil || reply.MessageType != dhcpv6.MessageReply {
				t.Fatalf("Confirm response = %#v, error %v", reply, err)
			}
			if hasOrgDHCPv6Option(reply.Options, dhcpv6.OptionIANA) {
				t.Fatalf("Confirm Reply must not include IA_NA options: %#v", reply.Options)
			}
			status := findDHCPv6Option(reply.Options, dhcpv6OptionStatusCode)
			if len(status) != 2 || status[0] != 0 || status[1] != test.status {
				t.Fatalf("Confirm status = %v, want code %d", status, test.status)
			}
		})
	}
	if reply, err := handler(ctx, makeConfirm()); err != nil || reply != nil {
		t.Fatalf("Confirm without addresses = %#v, %v; want no response", reply, err)
	}
	withServerID := makeConfirm(netip.MustParseAddr("2001:db8:3::a"))
	withServerID.Packet.Options = append(withServerID.Packet.Options, dhcpv6.Option{Code: dhcpv6.OptionServerID, Data: serverDUID})
	if reply, err := handler(ctx, withServerID); err != nil || reply != nil {
		t.Fatalf("Confirm with Server Identifier = %#v, %v; want no response", reply, err)
	}
	leases, total, err := svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "active", 10, 0)
	if err != nil || total != 0 || len(leases) != 0 {
		t.Fatalf("Confirm changed lease state: %#v, total %d, error %v", leases, total, err)
	}
}

func findDHCPv6Option(options []dhcpv6.Option, code uint16) []byte {
	for _, option := range options {
		if option.Code == code {
			return option.Data
		}
	}
	return nil
}

func TestOrgDHCPv6InformationRequestReturnsIdentifiersAndRejectsInvalidTargets(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "dhcpv6-info-owner")
	org := newOrg(t, svc, owner.ID, "dhcpv6-info-org")
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv6", Subnet: "2001:db8:5::/64", PoolStart: "2001:db8:5::10", PoolEnd: "2001:db8:5::20",
	})
	if err != nil {
		t.Fatal(err)
	}
	serverDUID := []byte{0, 3, 0x56, 0x78}
	resolver := func(context.Context, dhcpv6.Request) (OrgDHCPv6Assignment, error) {
		return OrgDHCPv6Assignment{OrgID: org.ID, ScopeID: scope.ID, ServerDUID: serverDUID}, nil
	}
	handler := svc.OrgDHCPv6PacketHandler(resolver)
	clientDUID := []byte{0, 3, 0x12, 0x34}
	request := dhcpv6.Request{Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageInformation,
		Options: []dhcpv6.Option{
			{Code: dhcpv6.OptionClientID, Data: clientDUID},
			{Code: 6, Data: []byte{0, 23, 0, 24}},
		},
	}}
	reply, err := handler(ctx, request)
	if err != nil || reply == nil || reply.MessageType != dhcpv6.MessageReply ||
		!hasDHCPv6Option(reply.Options, dhcpv6.OptionClientID, clientDUID) ||
		!hasDHCPv6Option(reply.Options, dhcpv6.OptionServerID, serverDUID) {
		t.Fatalf("Information-request response = %#v, error %v", reply, err)
	}

	request.Packet.Options = []dhcpv6.Option{{Code: 6, Data: []byte{0, 23}}}
	reply, err = handler(ctx, request)
	if err != nil || reply == nil || reply.MessageType != dhcpv6.MessageReply ||
		!hasDHCPv6Option(reply.Options, dhcpv6.OptionServerID, serverDUID) ||
		hasOrgDHCPv6Option(reply.Options, dhcpv6.OptionClientID) {
		t.Fatalf("Information-request without client ID response = %#v, error %v", reply, err)
	}

	for _, option := range []dhcpv6.Option{
		{Code: dhcpv6.OptionServerID, Data: []byte{0, 3, 0xaa, 0xbb}},
		{Code: dhcpv6.OptionIANA, Data: make([]byte, 12)},
		{Code: dhcpv6OptionIATA, Data: make([]byte, 4)},
		{Code: dhcpv6OptionIAPD, Data: make([]byte, 12)},
	} {
		request.Packet.Options = []dhcpv6.Option{{Code: dhcpv6.OptionClientID, Data: clientDUID}, option}
		if ignored, err := handler(ctx, request); err != nil || ignored != nil {
			t.Errorf("Information-request with option %d = %#v, %v; want ignored", option.Code, ignored, err)
		}
	}
}
