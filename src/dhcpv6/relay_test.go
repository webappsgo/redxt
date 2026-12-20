package dhcpv6

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func TestRelayInterfaceIDRoundTripsStableSiteAndInterfaceIdentity(t *testing.T) {
	want := RelayInterfaceID{AgentID: "agent-42", ScopeID: 7, SiteID: "datacenter-a", InterfaceName: "ens192"}
	encoded, err := EncodeRelayInterfaceID(want)
	if err != nil {
		t.Fatalf("EncodeRelayInterfaceID: %v", err)
	}
	got, err := ParseRelayInterfaceID(encoded)
	if err != nil || got != want {
		t.Fatalf("ParseRelayInterfaceID() = %+v, %v; want %+v", got, err, want)
	}
	other, err := EncodeRelayInterfaceID(RelayInterfaceID{AgentID: want.AgentID, ScopeID: want.ScopeID, SiteID: "datacenter-b", InterfaceName: want.InterfaceName})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(encoded, other) {
		t.Fatal("different site identity encoded identically")
	}
	otherScope, err := EncodeRelayInterfaceID(RelayInterfaceID{AgentID: want.AgentID, ScopeID: 8, SiteID: want.SiteID, InterfaceName: want.InterfaceName})
	if err != nil || bytes.Equal(encoded, otherScope) {
		t.Fatalf("different scope identity encoding = %x, %v", otherScope, err)
	}
}

func TestParseRelayInterfaceIDRejectsMalformedValues(t *testing.T) {
	valid, err := EncodeRelayInterfaceID(RelayInterfaceID{AgentID: "agent-42", ScopeID: 7, SiteID: "site-a", InterfaceName: "eth0"})
	if err != nil {
		t.Fatal(err)
	}
	trailing := append(append([]byte(nil), valid...), 0)
	truncated := append([]byte(nil), valid[:len(valid)-1]...)
	for _, value := range [][]byte{nil, []byte("other"), trailing, truncated} {
		if _, err := ParseRelayInterfaceID(value); err == nil {
			t.Errorf("ParseRelayInterfaceID accepted %x", value)
		}
	}
}

func TestDHCPv6RelayForwardAndReplyRoundTrip(t *testing.T) {
	identity := RelayInterfaceID{AgentID: "agent-42", ScopeID: 7, SiteID: "site-a", InterfaceName: "eth0"}
	client := Packet{MessageType: MessageSolicit, TransactionID: 0x123456}
	forward, err := EncapsulateRelayForward(client, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("fe80::2"), identity)
	if err != nil {
		t.Fatalf("EncapsulateRelayForward: %v", err)
	}
	forwardWire, err := MarshalPacket(forward)
	if err != nil {
		t.Fatalf("MarshalPacket relay-forward: %v", err)
	}
	parsedForward, err := ParsePacket(forwardWire)
	if err != nil {
		t.Fatalf("ParsePacket relay-forward: %v", err)
	}
	inner, chain, err := UnwrapRelayForward(parsedForward)
	if err != nil || inner.MessageType != MessageSolicit || inner.TransactionID != client.TransactionID || len(chain) != 1 {
		t.Fatalf("UnwrapRelayForward() = %+v, %+v, %v", inner, chain, err)
	}
	relayReply, err := WrapRelayReply(chain, Packet{MessageType: MessageReply, TransactionID: client.TransactionID})
	if err != nil {
		t.Fatalf("WrapRelayReply: %v", err)
	}
	replyWire, err := MarshalPacket(relayReply)
	if err != nil {
		t.Fatalf("MarshalPacket relay-reply: %v", err)
	}
	parsedReply, err := ParsePacket(replyWire)
	if err != nil {
		t.Fatalf("ParsePacket relay-reply: %v", err)
	}
	response, err := DecapsulateRelayReply(parsedReply, identity)
	if err != nil || response.MessageType != MessageReply || response.TransactionID != client.TransactionID {
		t.Fatalf("DecapsulateRelayReply() = %+v, %v", response, err)
	}
	if _, err := DecapsulateRelayReply(parsedReply, RelayInterfaceID{AgentID: "other", ScopeID: 7, SiteID: "site-a", InterfaceName: "eth0"}); err == nil {
		t.Fatal("DecapsulateRelayReply accepted another agent's interface identity")
	}
	if _, err := DecapsulateRelayReply(parsedReply, RelayInterfaceID{AgentID: "agent-42", ScopeID: 8, SiteID: "site-a", InterfaceName: "eth0"}); err == nil {
		t.Fatal("DecapsulateRelayReply accepted another scope's interface identity")
	}
}

func TestEncapsulateRelayForwardRejectsRelayPacketsAndInvalidAddresses(t *testing.T) {
	identity := RelayInterfaceID{AgentID: "agent-42", ScopeID: 7, SiteID: "site-a", InterfaceName: "eth0"}
	for _, test := range []struct {
		name   string
		packet Packet
		link   netip.Addr
		peer   netip.Addr
	}{
		{name: "relay message", packet: Packet{MessageType: MessageRelayForward}, link: netip.MustParseAddr("2001:db8::1"), peer: netip.MustParseAddr("fe80::2")},
		{name: "ipv4 link", packet: Packet{MessageType: MessageSolicit}, link: netip.MustParseAddr("192.0.2.1"), peer: netip.MustParseAddr("fe80::2")},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := EncapsulateRelayForward(test.packet, test.link, test.peer, identity); err == nil {
				t.Fatal("EncapsulateRelayForward accepted invalid input")
			}
		})
	}
	if _, err := ParsePacket([]byte{MessageRelayForward}); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("ParsePacket malformed relay error = %v", err)
	}
}
