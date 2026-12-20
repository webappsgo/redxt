package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

func TestDecodeOrgDHCPClientOptionsValidatesCodesAndWireValues(t *testing.T) {
	tests := []struct {
		name   string
		family string
		raw    string
		valid  bool
	}{
		{name: "IPv4 DNS option", family: "ipv4", raw: `{"6":"wAAB"}`, valid: true},
		{name: "IPv6 DNS option", family: "ipv6", raw: `{"23":"IAENuAAAAAAAAAAAAAAAUw=="}`, valid: true},
		{name: "managed IPv4 server identifier", family: "ipv4", raw: `{"54":"wAAB"}`},
		{name: "managed IPv4 Client FQDN", family: "ipv4", raw: `{"81":"AQAA"}`},
		{name: "managed IPv6 server identifier", family: "ipv6", raw: `{"2":"AAMSNBI="}`},
		{name: "managed IPv6 Client FQDN", family: "ipv6", raw: `{"39":"AA=="}`},
		{name: "managed IPv6 option request", family: "ipv6", raw: `{"6":"AAc="}`},
		{name: "noncanonical option number", family: "ipv4", raw: `{"06":"wAAB"}`},
		{name: "duplicate option number", family: "ipv4", raw: `{"6":"wAAB","6":"wAAC"}`},
		{name: "nondecimal option number", family: "ipv4", raw: `{"dns":"wAAB"}`},
		{name: "nonstring data", family: "ipv4", raw: `{"6":null}`},
		{name: "invalid base64", family: "ipv4", raw: `{"6":"not base64!"}`},
		{name: "wrong family", family: "ipv4", raw: `{"300":"wAAB"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := decodeOrgDHCPClientOptions(json.RawMessage(test.raw), test.family)
			if (err == nil) != test.valid {
				t.Fatalf("decodeOrgDHCPClientOptions(%s, %q) error = %v, valid = %v", test.family, test.raw, err, test.valid)
			}
		})
	}
}

func TestOrgDHCPv4ClientOptionsAreAppliedToOfferAndInform(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "dhcpv4-options-owner")
	org := newOrg(t, svc, owner.ID, "dhcpv4-options-org")
	dns := netip.MustParseAddr("192.0.2.53").AsSlice()
	clientOptions := json.RawMessage(fmt.Sprintf(`{"6":%q}`, base64.StdEncoding.EncodeToString(dns)))
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30",
		ClientOptions: clientOptions,
	})
	if err != nil {
		t.Fatal(err)
	}
	serverID := netip.MustParseAddr("192.0.2.1")
	handler := svc.OrgDHCPv4PacketHandler(func(context.Context, dhcpv4.Request) (OrgDHCPv4Assignment, error) {
		return OrgDHCPv4Assignment{OrgID: org.ID, ScopeID: scope.ID, ServerIdentifier: serverID, LeaseSeconds: 3600}, nil
	})
	client := dhcpv4.Request{Packet: dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, CHAddr: []byte{0, 1, 2, 3, 4, 5},
		Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}},
	}}
	offer, err := handler(ctx, client)
	if err != nil || offer == nil || string(offer.Options[6]) != string(dns) {
		t.Fatalf("DHCPv4 offer option 6 = %x, error = %v", optionDataV4(offer, 6), err)
	}
	client.Packet.CIAddr = netip.MustParseAddr("192.0.2.25").AsSlice()
	client.Packet.Options = map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageInform}}
	inform, err := handler(ctx, client)
	if err != nil || inform == nil || string(inform.Options[6]) != string(dns) {
		t.Fatalf("DHCPv4 INFORM option 6 = %x, error = %v", optionDataV4(inform, 6), err)
	}
}

func TestOrgDHCPv6ClientOptionsAreAppliedToAdvertiseAndInformationReply(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "dhcpv6-options-owner")
	org := newOrg(t, svc, owner.ID, "dhcpv6-options-org")
	dns := netip.MustParseAddr("2001:db8::53").AsSlice()
	clientOptions := json.RawMessage(fmt.Sprintf(`{"23":%q}`, base64.StdEncoding.EncodeToString(dns)))
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv6", Subnet: "2001:db8:2::/64", PoolStart: "2001:db8:2::10", PoolEnd: "2001:db8:2::20",
		ClientOptions: clientOptions,
	})
	if err != nil {
		t.Fatal(err)
	}
	clientDUID, serverDUID := []byte{0, 3, 0x12, 0x34}, []byte{0, 3, 0x56, 0x78}
	identity, err := dhcpv6.MarshalIdentityAssociation(dhcpv6.IdentityAssociation{IAID: 7})
	if err != nil {
		t.Fatal(err)
	}
	handler := svc.OrgDHCPv6PacketHandler(func(context.Context, dhcpv6.Request) (OrgDHCPv6Assignment, error) {
		return OrgDHCPv6Assignment{OrgID: org.ID, ScopeID: scope.ID, ServerDUID: serverDUID, LeaseSeconds: 3600}, nil
	})
	solicit := dhcpv6.Request{Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageSolicit,
		Options: []dhcpv6.Option{{Code: dhcpv6.OptionClientID, Data: clientDUID}, {Code: dhcpv6.OptionIANA, Data: identity}},
	}}
	advertise, err := handler(ctx, solicit)
	if err != nil || advertise == nil || !hasDHCPv6Option(advertise.Options, 23, dns) {
		t.Fatalf("DHCPv6 Advertise DNS option = %#v, error = %v", optionDataV6(advertise, 23), err)
	}
	information := dhcpv6.Request{Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageInformation,
		Options: []dhcpv6.Option{{Code: dhcpv6.OptionClientID, Data: clientDUID}},
	}}
	reply, err := handler(ctx, information)
	if err != nil || reply == nil || !hasDHCPv6Option(reply.Options, 23, dns) {
		t.Fatalf("DHCPv6 Information-reply DNS option = %#v, error = %v", optionDataV6(reply, 23), err)
	}
}

func optionDataV4(packet *dhcpv4.Packet, code byte) []byte {
	if packet == nil {
		return nil
	}
	return packet.Options[code]
}

func optionDataV6(packet *dhcpv6.Packet, code uint16) []byte {
	if packet == nil {
		return nil
	}
	for _, option := range packet.Options {
		if option.Code == code {
			return option.Data
		}
	}
	return nil
}
