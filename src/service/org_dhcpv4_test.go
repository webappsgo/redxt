package service

import (
	"context"
	"encoding/json"
	"net/netip"
	"strconv"
	"testing"

	"github.com/webappsgo/redxt/src/dhcpname"
	"github.com/webappsgo/redxt/src/dhcpv4"
)

func TestOrgDHCPv4PacketHandlerOffersAndAcknowledgesSelectedLease(t *testing.T) {
	ctx := context.Background()
	svc := newTestService(t)
	owner := newUser(t, svc, "dhcpv4-handler-owner")
	org := newOrg(t, svc, owner.ID, "dhcpv4-handler-org")
	zone, err := svc.CreateZone(ctx, org.ID, owner.ID, ZoneInput{Name: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.store.VerifyZone(ctx, org.ID, zone.ID); err != nil {
		t.Fatal(err)
	}
	scope, err := svc.CreateOrgDHCPScope(ctx, org.ID, owner.ID, OrgDHCPScopeInput{
		Family: "ipv4", Subnet: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.30",
		DNSUpdatePolicy: json.RawMessage(`{"enabled":true,"forward_zone_id":` + strconv.FormatInt(zone.ID, 10) + `}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	serverID := netip.MustParseAddr("192.0.2.1")
	handler := svc.OrgDHCPv4PacketHandler(func(_ context.Context, _ dhcpv4.Request) (OrgDHCPv4Assignment, error) {
		return OrgDHCPv4Assignment{OrgID: org.ID, ScopeID: scope.ID, ServerIdentifier: serverID, LeaseSeconds: 3600}, nil
	})
	clientHardwareAddress := []byte{0, 1, 2, 3, 4, 5}
	clientFQDN := []byte{dhcpname.FlagEncoding | dhcpname.FlagServer, 0, 0, 4, 'h', 'o', 's', 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0}
	discover := dhcpv4.Request{Packet: dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, CHAddr: clientHardwareAddress,
		Options: map[byte][]byte{dhcpv4.OptionMessageType: {1}, dhcpv4.OptionClientFQDN: clientFQDN},
	}}
	offer, err := handler(ctx, discover)
	if err != nil {
		t.Fatalf("DHCPDISCOVER: %v", err)
	}
	if messageType, err := offer.MessageType(); err != nil || messageType != 2 {
		t.Fatalf("DHCPOFFER type = %d, %v", messageType, err)
	}
	if !offer.YIAddr.Equal(netip.MustParseAddr("192.0.2.20").AsSlice()) || string(offer.Options[dhcpv4.OptionSubnetMask]) != string([]byte{255, 255, 255, 0}) {
		t.Fatalf("DHCPOFFER address or subnet mask = %v, %x", offer.YIAddr, offer.Options[dhcpv4.OptionSubnetMask])
	}
	if got := netip.AddrFrom4([4]byte(offer.Options[dhcpv4.OptionServerIdentifier])); got != serverID {
		t.Fatalf("DHCPOFFER server identifier = %s, want %s", got, serverID)
	}
	offerFQDN, err := dhcpname.ParseDHCPv4FQDN(offer.Options[dhcpv4.OptionClientFQDN])
	if err != nil || offerFQDN.Name != "host.example.test." || offerFQDN.Flags != dhcpname.FlagEncoding|dhcpname.FlagServer ||
		offerFQDN.RCODE1 != 255 || offerFQDN.RCODE2 != 255 {
		t.Fatalf("DHCPOFFER Client FQDN = %#v, error %v", offerFQDN, err)
	}
	inform := dhcpv4.Request{Packet: dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, CIAddr: netip.MustParseAddr("192.0.2.50").AsSlice(),
		CHAddr:  clientHardwareAddress,
		Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageInform}},
	}}
	informHandler := svc.OrgDHCPv4PacketHandler(func(_ context.Context, _ dhcpv4.Request) (OrgDHCPv4Assignment, error) {
		return OrgDHCPv4Assignment{OrgID: org.ID, ScopeID: scope.ID, ServerIdentifier: serverID}, nil
	})
	informAck, err := informHandler(ctx, inform)
	if err != nil {
		t.Fatalf("DHCPINFORM: %v", err)
	}
	if messageType, err := informAck.MessageType(); err != nil || messageType != dhcpv4.MessageAck ||
		len(informAck.YIAddr) != 0 || len(informAck.Options[dhcpv4.OptionIPAddressLeaseTime]) != 0 ||
		string(informAck.Options[dhcpv4.OptionSubnetMask]) != string([]byte{255, 255, 255, 0}) {
		t.Fatalf("DHCPINFORM ACK = %#v, %v; want no lease and the scope mask", informAck, err)
	}
	offeredLeases, offeredTotal, err := svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "offered", 10, 0)
	if err != nil || offeredTotal != 1 || len(offeredLeases) != 1 || offeredLeases[0].State != "offered" {
		t.Fatalf("leases after DHCPINFORM = %#v, total %d, error %v; want the original offer unchanged", offeredLeases, offeredTotal, err)
	}

	foreignServerRequest := dhcpv4.Request{Packet: dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, CHAddr: clientHardwareAddress,
		Options: map[byte][]byte{
			dhcpv4.OptionMessageType:      {3},
			dhcpv4.OptionRequestedAddress: netip.MustParseAddr("192.0.2.20").AsSlice(),
			dhcpv4.OptionServerIdentifier: netip.MustParseAddr("192.0.2.2").AsSlice(),
		},
	}}
	if ignored, err := handler(ctx, foreignServerRequest); err != nil || ignored != nil {
		t.Fatalf("request selecting another server = %#v, %v; want ignored", ignored, err)
	}

	request := discover
	request.Packet.Options = map[byte][]byte{
		dhcpv4.OptionMessageType:      {3},
		dhcpv4.OptionRequestedAddress: offer.YIAddr.To4(),
		dhcpv4.OptionServerIdentifier: serverID.AsSlice(),
		dhcpv4.OptionClientFQDN:       clientFQDN,
	}
	ack, err := handler(ctx, request)
	if err != nil {
		t.Fatalf("DHCPREQUEST: %v", err)
	}
	if messageType, err := ack.MessageType(); err != nil || messageType != 5 || !ack.YIAddr.Equal(offer.YIAddr) {
		t.Fatalf("DHCPACK = type %d, address %v, error %v", messageType, ack.YIAddr, err)
	}
	ackFQDN, err := dhcpname.ParseDHCPv4FQDN(ack.Options[dhcpv4.OptionClientFQDN])
	if err != nil || ackFQDN.Flags != dhcpname.FlagEncoding|dhcpname.FlagServer {
		t.Fatalf("DHCPACK Client FQDN = %#v, error %v", ackFQDN, err)
	}
	leases, total, err := svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "active", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 || leases[0].Address != "192.0.2.20" || leases[0].Hostname != "host.example.test" {
		t.Fatalf("active lease = %#v, total %d, error %v", leases, total, err)
	}
	zoneRecords, err := svc.store.ListZoneRecords(ctx, org.ID, zone.ID)
	if err != nil {
		t.Fatal(err)
	}
	var forwardUpdated bool
	for _, record := range zoneRecords {
		if record.Name == "host.example.test." && record.Type == "A" && record.RData == "192.0.2.20" {
			forwardUpdated = true
		}
	}
	if !forwardUpdated {
		t.Fatalf("DNS records = %#v; want the lease A record", zoneRecords)
	}
	repeatedOffer, err := handler(ctx, discover)
	if err != nil {
		t.Fatalf("DHCPDISCOVER for an active lease: %v", err)
	}
	if messageType, err := repeatedOffer.MessageType(); err != nil || messageType != dhcpv4.MessageOffer || !repeatedOffer.YIAddr.Equal(ack.YIAddr) {
		t.Fatalf("active-lease DHCPOFFER = type %d, address %v, error %v", messageType, repeatedOffer.YIAddr, err)
	}
	leases, total, err = svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "active", 10, 0)
	if err != nil || total != 1 || len(leases) != 1 {
		t.Fatalf("active lease after repeated DHCPDISCOVER = %#v, total %d, error %v", leases, total, err)
	}

	request.Packet.Options[dhcpv4.OptionRequestedAddress] = netip.MustParseAddr("192.0.2.99").AsSlice()
	nak, err := handler(ctx, request)
	if err != nil {
		t.Fatalf("out-of-pool DHCPREQUEST: %v", err)
	}
	if messageType, err := nak.MessageType(); err != nil || messageType != 6 || len(nak.YIAddr) != 0 {
		t.Fatalf("DHCPNAK = type %d, address %v, error %v", messageType, nak.YIAddr, err)
	}
	release := dhcpv4.Request{Packet: dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, CHAddr: clientHardwareAddress,
		CIAddr: offer.YIAddr.To4(),
		Options: map[byte][]byte{
			dhcpv4.OptionMessageType:      {7},
			dhcpv4.OptionServerIdentifier: netip.MustParseAddr("192.0.2.2").AsSlice(),
		},
	}}
	delete(release.Packet.Options, dhcpv4.OptionServerIdentifier)
	if response, err := handler(ctx, release); err != nil || response != nil {
		t.Fatalf("DHCPRELEASE without server identifier = %#v, %v; want ignored", response, err)
	}
	release.Packet.Options[dhcpv4.OptionServerIdentifier] = netip.MustParseAddr("192.0.2.2").AsSlice()
	if response, err := handler(ctx, release); err != nil || response != nil {
		t.Fatalf("DHCPRELEASE for another server = %#v, %v; want ignored", response, err)
	}
	release.Packet.Options[dhcpv4.OptionServerIdentifier] = serverID.AsSlice()
	release.Packet.Options[dhcpv4.OptionIPAddressLeaseTime] = []byte{0, 0, 0, 1}
	if response, err := handler(ctx, release); err != nil || response != nil {
		t.Fatalf("DHCPRELEASE with prohibited lease-time option = %#v, %v; want ignored", response, err)
	}
	delete(release.Packet.Options, dhcpv4.OptionIPAddressLeaseTime)
	if response, err := handler(ctx, release); err != nil || response != nil {
		t.Fatalf("DHCPRELEASE = %#v, %v; want no response", response, err)
	}
	released, releasedTotal, err := svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "released", 10, 0)
	if err != nil || releasedTotal != 1 || len(released) != 1 || released[0].Address != "192.0.2.20" {
		t.Fatalf("released lease = %#v, total %d, error %v", released, releasedTotal, err)
	}
	active, activeTotal, err := svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "active", 10, 0)
	if err != nil || activeTotal != 0 || len(active) != 0 {
		t.Fatalf("active leases after release = %#v, total %d, error %v", active, activeTotal, err)
	}
	decline := dhcpv4.Request{Packet: dhcpv4.Packet{
		Op: dhcpv4.BOOTPRequest, HType: 1, HLen: 6, CHAddr: clientHardwareAddress,
		Options: map[byte][]byte{
			dhcpv4.OptionMessageType:      {dhcpv4.MessageDecline},
			dhcpv4.OptionRequestedAddress: netip.MustParseAddr("192.0.2.25").AsSlice(),
			dhcpv4.OptionServerIdentifier: serverID.AsSlice(),
		},
	}}
	decline.Packet.Options[dhcpv4.OptionIPAddressLeaseTime] = []byte{0, 0, 0, 1}
	if response, err := handler(ctx, decline); err != nil || response != nil {
		t.Fatalf("DHCPDECLINE with prohibited lease-time option = %#v, %v; want ignored", response, err)
	}
	delete(decline.Packet.Options, dhcpv4.OptionIPAddressLeaseTime)
	if response, err := handler(ctx, decline); err != nil || response != nil {
		t.Fatalf("DHCPDECLINE = %#v, %v; want no response", response, err)
	}
	declined, declinedTotal, err := svc.store.ListOrgDHCPLeases(ctx, org.ID, scope.ID, "declined", 10, 0)
	if err != nil || declinedTotal != 1 || len(declined) != 1 || declined[0].Address != "192.0.2.25" || declined[0].ExpiresAt != nil {
		t.Fatalf("declined lease = %#v, total %d, error %v; want a held address", declined, declinedTotal, err)
	}
	if _, err := svc.AllocateOrgDHCPLeaseAtAddress(ctx, org.ID, scope.ID, "another-client", netip.MustParseAddr("192.0.2.25"), 3600, "offered"); err == nil {
		t.Fatal("declined address was allocated again")
	}

}
