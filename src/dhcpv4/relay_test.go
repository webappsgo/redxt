package dhcpv4

import (
	"bytes"
	"errors"
	"net"
	"testing"
)

func TestRelayAgentInformationRoundTripsAgentAndCircuitIdentity(t *testing.T) {
	value, err := EncodeRelayAgentInformation("agent-42", 7, "datacenter-a", "ens192")
	if err != nil {
		t.Fatalf("EncodeRelayAgentInformation: %v", err)
	}
	packet := Packet{Op: BOOTPRequest, HType: 1, HLen: 6, CHAddr: []byte{0, 1, 2, 3, 4, 5}, Options: map[byte][]byte{
		OptionRelayAgentInformation: value,
	}}
	wire, err := MarshalPacket(packet)
	if err != nil {
		t.Fatalf("MarshalPacket: %v", err)
	}
	parsed, err := ParsePacket(wire)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	identity, err := ParseRelayAgentInformation(parsed.Options[OptionRelayAgentInformation])
	if err != nil {
		t.Fatalf("ParseRelayAgentInformation: %v", err)
	}
	wantCircuitID := RelayCircuitID(7, "datacenter-a", "ens192")
	if identity.AgentID != "agent-42" || identity.ScopeID != 7 || !bytes.Equal(identity.CircuitID[:], wantCircuitID[:]) {
		t.Fatalf("relay identity = %+v", identity)
	}
	otherCircuitID := RelayCircuitID(7, "datacenter-b", "ens192")
	if bytes.Equal(identity.CircuitID[:], otherCircuitID[:]) {
		t.Fatal("distinct site identities produced the same circuit ID")
	}
	otherScopeID := RelayCircuitID(8, "datacenter-a", "ens192")
	if bytes.Equal(identity.CircuitID[:], otherScopeID[:]) {
		t.Fatal("distinct scope identities produced the same circuit ID")
	}
}

func TestParseRelayAgentInformationRejectsMalformedOrOpenIdentity(t *testing.T) {
	tests := []struct {
		name  string
		value []byte
	}{
		{name: "truncated suboption", value: []byte{relayCircuitIDSuboption}},
		{name: "suboption overrun", value: []byte{relayCircuitIDSuboption, 32, 1}},
		{name: "duplicate circuit id", value: bytes.Repeat([]byte{relayCircuitIDSuboption, 0}, 2)},
		{name: "unsupported suboption", value: []byte{99, 0}},
		{name: "missing remote id", value: func() []byte {
			value, _ := EncodeRelayAgentInformation("agent-42", 1, "site-a", "eth0")
			return value[:34]
		}()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ParseRelayAgentInformation(test.value); !errors.Is(err, ErrMalformedPacket) {
				t.Fatalf("ParseRelayAgentInformation error = %v, want ErrMalformedPacket", err)
			}
		})
	}
}

func TestEncodeRelayAgentInformationRejectsInvalidIdentity(t *testing.T) {
	for _, item := range [][3]string{
		{"", "site-a", "eth0"},
		{"agent-42", "bad site", "eth0"},
		{"agent-42", "site-a", ""},
		{"agent-42", "site-a", "eth\x00zero"},
	} {
		if _, err := EncodeRelayAgentInformation(item[0], 1, item[1], item[2]); err == nil {
			t.Errorf("EncodeRelayAgentInformation accepted %#v", item)
		}
	}
}

func TestRelayPacketEncapsulationAndResponseCleanup(t *testing.T) {
	linkAddress := net.IPv4(192, 0, 2, 1)
	request := Packet{
		Op: BOOTPRequest, HType: 1, HLen: 6, Hops: 2,
		CHAddr: []byte{0, 1, 2, 3, 4, 5}, Options: map[byte][]byte{OptionMessageType: {MessageDiscover}},
	}
	forwarded, err := EncapsulateRelayRequest(request, linkAddress, "agent-42", 7, "site-a", "eth0")
	if err != nil {
		t.Fatalf("EncapsulateRelayRequest: %v", err)
	}
	if forwarded.Hops != 3 || !forwarded.GIAddr.Equal(linkAddress) || len(forwarded.Options[OptionRelayAgentInformation]) == 0 {
		t.Fatalf("forwarded packet = %+v", forwarded)
	}
	if request.Hops != 2 || len(request.GIAddr) != 0 || len(request.Options[OptionRelayAgentInformation]) != 0 {
		t.Fatalf("relay modified the original client packet: %+v", request)
	}
	response := forwarded
	response.Op = BOOTPReply
	response.YIAddr = net.IPv4(192, 0, 2, 20)
	clientResponse, err := DecapsulateRelayResponse(response, linkAddress, "agent-42", 7, "site-a", "eth0")
	if err != nil {
		t.Fatalf("DecapsulateRelayResponse: %v", err)
	}
	if !clientResponse.GIAddr.Equal(net.IPv4zero) || len(clientResponse.Options[OptionRelayAgentInformation]) != 0 ||
		!clientResponse.YIAddr.Equal(net.IPv4(192, 0, 2, 20)) {
		t.Fatalf("client response retained relay state: %+v", clientResponse)
	}
	if _, err := DecapsulateRelayResponse(response, net.IPv4(192, 0, 2, 2), "agent-42", 7, "site-a", "eth0"); err == nil {
		t.Fatal("DecapsulateRelayResponse accepted a response for another relay link")
	}
	if _, err := DecapsulateRelayResponse(response, linkAddress, "other-agent", 7, "site-a", "eth0"); err == nil {
		t.Fatal("DecapsulateRelayResponse accepted another agent's relay identity")
	}
	if _, err := DecapsulateRelayResponse(response, linkAddress, "agent-42", 8, "site-a", "eth0"); err == nil {
		t.Fatal("DecapsulateRelayResponse accepted another scope's relay identity")
	}
}

func TestMarshalPacketPlacesRelayAgentInformationLast(t *testing.T) {
	packet := Packet{Op: BOOTPReply, Options: map[byte][]byte{
		OptionMessageType:           {MessageOffer},
		OptionRelayAgentInformation: {1, 0},
		200:                         {1},
	}}
	wire, err := MarshalPacket(packet)
	if err != nil {
		t.Fatalf("MarshalPacket: %v", err)
	}
	lastOption := byte(0)
	for offset := OptionsOffset; offset < len(wire); {
		code := wire[offset]
		offset++
		if code == OptionEnd {
			break
		}
		if code == OptionPad || offset >= len(wire) {
			t.Fatalf("unexpected DHCP option framing at offset %d", offset-1)
		}
		length := int(wire[offset])
		offset++
		if offset+length > len(wire) {
			t.Fatalf("truncated DHCP option %d", code)
		}
		lastOption = code
		offset += length
	}
	if lastOption != OptionRelayAgentInformation {
		t.Fatalf("last encoded DHCP option = %d, want relay-agent information option %d", lastOption, OptionRelayAgentInformation)
	}
}
