package dhcpv6

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func TestClientMessageRoundTripPreservesTransactionAndOptionOrder(t *testing.T) {
	packet := Packet{
		MessageType:   MessageSolicit,
		TransactionID: 0xabcdef,
		Options: []Option{
			{Code: OptionClientID, Data: []byte{0, 1, 0xaa, 0xbb}},
			{Code: 65000, Data: []byte{1, 2, 3}},
			{Code: 65000, Data: []byte{4}},
		},
	}
	wire, err := MarshalPacket(packet)
	if err != nil {
		t.Fatalf("MarshalPacket: %v", err)
	}
	parsed, err := ParsePacket(wire)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if parsed.MessageType != packet.MessageType || parsed.TransactionID != packet.TransactionID || len(parsed.Options) != len(packet.Options) {
		t.Fatalf("parsed packet header/options = %#v", parsed)
	}
	for i := range packet.Options {
		if parsed.Options[i].Code != packet.Options[i].Code || !bytes.Equal(parsed.Options[i].Data, packet.Options[i].Data) {
			t.Errorf("option %d = %#v, want %#v", i, parsed.Options[i], packet.Options[i])
		}
	}
}

func TestRelayMessageRoundTrip(t *testing.T) {
	inner, err := MarshalPacket(Packet{MessageType: MessageSolicit, TransactionID: 0x123456})
	if err != nil {
		t.Fatal(err)
	}
	packet := Packet{
		MessageType: MessageRelayForward, HopCount: 8,
		LinkAddress: netip.MustParseAddr("2001:db8:2::1"),
		PeerAddress: netip.MustParseAddr("fe80::2"),
		Options: []Option{
			{Code: OptionInterfaceID, Data: []byte("uplink-a")},
			{Code: OptionRelayMsg, Data: inner},
		},
	}
	wire, err := MarshalPacket(packet)
	if err != nil {
		t.Fatalf("MarshalPacket: %v", err)
	}
	parsed, err := ParsePacket(wire)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	if parsed.MessageType != MessageRelayForward || parsed.HopCount != 8 || parsed.LinkAddress != packet.LinkAddress || parsed.PeerAddress != packet.PeerAddress {
		t.Fatalf("parsed relay header = %#v", parsed)
	}
	if len(parsed.Options) != 2 || parsed.Options[0].Code != OptionInterfaceID ||
		parsed.Options[1].Code != OptionRelayMsg || !bytes.Equal(parsed.Options[1].Data, inner) {
		t.Fatalf("parsed relay options = %#v", parsed.Options)
	}
}

func TestUnwrapAndWrapNestedRelayPath(t *testing.T) {
	clientBytes, err := MarshalPacket(Packet{MessageType: MessageSolicit, TransactionID: 0x123456})
	if err != nil {
		t.Fatal(err)
	}
	innerForward := Packet{
		MessageType: MessageRelayForward, HopCount: 0,
		LinkAddress: netip.MustParseAddr("2001:db8:2::1"), PeerAddress: netip.MustParseAddr("fe80::10"),
		Options: []Option{{Code: OptionRelayMsg, Data: clientBytes}, {Code: OptionInterfaceID, Data: []byte("site-a-lan")}},
	}
	innerBytes, err := MarshalPacket(innerForward)
	if err != nil {
		t.Fatal(err)
	}
	outerForward := Packet{
		MessageType: MessageRelayForward, HopCount: 1,
		LinkAddress: netip.IPv6Unspecified(), PeerAddress: netip.MustParseAddr("2001:db8::20"),
		Options: []Option{{Code: OptionRelayMsg, Data: innerBytes}, {Code: OptionInterfaceID, Data: []byte("relay-uplink")}},
	}
	client, chain, err := UnwrapRelayForward(outerForward)
	if err != nil || client.MessageType != MessageSolicit || client.TransactionID != 0x123456 || len(chain) != 2 {
		t.Fatalf("UnwrapRelayForward() = packet %#v, chain %#v, error %v", client, chain, err)
	}
	reply, err := WrapRelayReply(chain, Packet{MessageType: MessageAdvertise, TransactionID: client.TransactionID})
	if err != nil || reply.MessageType != MessageRelayReply || reply.HopCount != 1 || reply.PeerAddress != outerForward.PeerAddress {
		t.Fatalf("WrapRelayReply() = %#v, error %v", reply, err)
	}
	outerPayload, ok := findOption(reply.Options, OptionRelayMsg)
	if !ok {
		t.Fatal("outer relay-reply has no Relay Message option")
	}
	innerReply, err := ParsePacket(outerPayload)
	if err != nil || innerReply.MessageType != MessageRelayReply || innerReply.HopCount != 0 || innerReply.LinkAddress != innerForward.LinkAddress {
		t.Fatalf("inner relay-reply = %#v, error %v", innerReply, err)
	}
	if interfaceID, ok := findOption(innerReply.Options, OptionInterfaceID); !ok || string(interfaceID) != "site-a-lan" {
		t.Fatalf("inner Interface-ID = %q, present %v", interfaceID, ok)
	}
	clientReplyBytes, ok := findOption(innerReply.Options, OptionRelayMsg)
	if !ok {
		t.Fatal("inner relay-reply has no Relay Message option")
	}
	clientReply, err := ParsePacket(clientReplyBytes)
	if err != nil || clientReply.MessageType != MessageAdvertise || clientReply.TransactionID != client.TransactionID {
		t.Fatalf("client response = %#v, error %v", clientReply, err)
	}
}

func findOption(options []Option, code uint16) ([]byte, bool) {
	for _, option := range options {
		if option.Code == code {
			return option.Data, true
		}
	}
	return nil, false
}

func TestParsePacketRejectsMalformedFrames(t *testing.T) {
	tests := []struct {
		name string
		wire []byte
	}{
		{name: "empty"},
		{name: "truncated client header", wire: []byte{MessageSolicit, 0, 0}},
		{name: "truncated option header", wire: []byte{MessageSolicit, 0, 0, 1, 0, 1, 0}},
		{name: "option exceeds packet", wire: []byte{MessageSolicit, 0, 0, 1, 0, 1, 0, 2, 0xaa}},
		{name: "truncated relay header", wire: []byte{MessageRelayForward}},
		{name: "relay-only option in client message", wire: []byte{MessageSolicit, 0, 0, 1, 0, 18, 0, 0}},
		{name: "relay hop limit", wire: relayWire(9, []byte{MessageSolicit, 0, 0, 1})},
		{name: "relay message missing", wire: relayWire(0, nil)},
		{name: "relay message too short", wire: relayWire(0, []byte{MessageSolicit})},
		{name: "duplicate relay message", wire: relayWireWithOptions(0,
			Option{Code: OptionRelayMsg, Data: []byte{MessageSolicit, 0, 0, 1}},
			Option{Code: OptionRelayMsg, Data: []byte{MessageSolicit, 0, 0, 2}})},
		{name: "duplicate interface id", wire: relayWireWithOptions(0,
			Option{Code: OptionRelayMsg, Data: []byte{MessageSolicit, 0, 0, 1}},
			Option{Code: OptionInterfaceID, Data: []byte("a")},
			Option{Code: OptionInterfaceID, Data: []byte("b")})},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ParsePacket(test.wire); !errors.Is(err, ErrMalformedPacket) {
				t.Fatalf("ParsePacket error = %v, want ErrMalformedPacket", err)
			}
		})
	}
}

func TestMarshalPacketRejectsInvalidFieldsAndOversizedOptions(t *testing.T) {
	tests := []struct {
		name   string
		packet Packet
	}{
		{name: "zero message type", packet: Packet{}},
		{name: "transaction id exceeds 24 bits", packet: Packet{MessageType: MessageSolicit, TransactionID: 0x1000000}},
		{name: "relay missing IPv6 addresses", packet: Packet{MessageType: MessageRelayReply}},
		{name: "relay hop limit", packet: Packet{MessageType: MessageRelayReply, HopCount: 9,
			LinkAddress: netip.IPv6Unspecified(), PeerAddress: netip.IPv6Loopback(),
			Options: []Option{{Code: OptionRelayMsg, Data: []byte{MessageReply, 0, 0, 1}}}}},
		{name: "option length exceeds 16 bits", packet: Packet{MessageType: MessageSolicit, Options: []Option{{Code: 1, Data: make([]byte, 65536)}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := MarshalPacket(test.packet); !errors.Is(err, ErrMalformedPacket) {
				t.Fatalf("MarshalPacket error = %v, want ErrMalformedPacket", err)
			}
		})
	}
}

func relayWire(hopCount byte, inner []byte) []byte {
	return relayHeaderWithOptions(hopCount, Option{Code: OptionRelayMsg, Data: inner})
}

func relayWireWithOptions(hopCount byte, options ...Option) []byte {
	return relayHeaderWithOptions(hopCount, options...)
}

func relayHeaderWithOptions(hopCount byte, options ...Option) []byte {
	data := make([]byte, RelayHeaderSize)
	data[0], data[1] = MessageRelayForward, hopCount
	for _, option := range options {
		data = append(data, byte(option.Code>>8), byte(option.Code), byte(len(option.Data)>>8), byte(len(option.Data)))
		data = append(data, option.Data...)
	}
	return data
}
