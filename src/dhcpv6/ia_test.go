package dhcpv6

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func TestIdentityAssociationAndIAAddressRoundTrip(t *testing.T) {
	addressBody, err := MarshalIAAddress(IAAddress{
		Address: netip.MustParseAddr("2001:db8:4::20"), PreferredLifetime: 1800, ValidLifetime: 3600,
		Options: []Option{{Code: 65001, Data: []byte("address-data")}},
	})
	if err != nil {
		t.Fatalf("MarshalIAAddress: %v", err)
	}
	iaBody, err := MarshalIdentityAssociation(IdentityAssociation{
		IAID: 0x10203040, T1: 1200, T2: 2400,
		Options: []Option{
			{Code: OptionIAAddress, Data: addressBody},
			{Code: 65002, Data: []byte{1, 2}},
		},
	})
	if err != nil {
		t.Fatalf("MarshalIdentityAssociation: %v", err)
	}
	packetWire, err := MarshalPacket(Packet{
		MessageType: MessageReply, TransactionID: 0xabc123,
		Options: []Option{{Code: OptionIANA, Data: iaBody}},
	})
	if err != nil {
		t.Fatalf("MarshalPacket: %v", err)
	}
	packet, err := ParsePacket(packetWire)
	if err != nil {
		t.Fatalf("ParsePacket: %v", err)
	}
	association, err := ParseIdentityAssociation(packet.Options[0].Data)
	if err != nil {
		t.Fatalf("ParseIdentityAssociation: %v", err)
	}
	if association.IAID != 0x10203040 || association.T1 != 1200 || association.T2 != 2400 || len(association.Options) != 2 {
		t.Fatalf("IA_NA = %#v", association)
	}
	assignment, err := ParseIAAddress(association.Options[0].Data)
	if err != nil {
		t.Fatalf("ParseIAAddress: %v", err)
	}
	if assignment.Address != netip.MustParseAddr("2001:db8:4::20") || assignment.PreferredLifetime != 1800 ||
		assignment.ValidLifetime != 3600 || len(assignment.Options) != 1 || !bytes.Equal(assignment.Options[0].Data, []byte("address-data")) {
		t.Fatalf("IAADDR = %#v", assignment)
	}
}

func TestIdentityAssociationRetainsClientT1AndT2Values(t *testing.T) {
	var body []byte
	body = append(body, 0, 0, 0, 1, 0, 0, 0, 8, 0, 0, 0, 4)
	association, err := ParseIdentityAssociation(body)
	if err != nil {
		t.Fatal(err)
	}
	if association.T1 != 8 || association.T2 != 4 {
		t.Fatalf("client T1/T2 = %d/%d, want unchanged values for server-side ignore", association.T1, association.T2)
	}
}

func TestIdentityAssociationAndIAAddressRejectMalformedBodies(t *testing.T) {
	for _, body := range [][]byte{nil, make([]byte, 11)} {
		if _, err := ParseIdentityAssociation(body); !errors.Is(err, ErrMalformedPacket) {
			t.Errorf("ParseIdentityAssociation(%d bytes) error = %v", len(body), err)
		}
	}
	for _, body := range [][]byte{nil, make([]byte, 23)} {
		if _, err := ParseIAAddress(body); !errors.Is(err, ErrMalformedPacket) {
			t.Errorf("ParseIAAddress(%d bytes) error = %v", len(body), err)
		}
	}
	if _, err := ParseIdentityAssociation(append(make([]byte, 12), 0, 1, 0)); !errors.Is(err, ErrMalformedPacket) {
		t.Errorf("ParseIdentityAssociation with malformed nested option = %v", err)
	}
	if _, err := ParseIAAddress(append(make([]byte, 24), 0, 1, 0)); !errors.Is(err, ErrMalformedPacket) {
		t.Errorf("ParseIAAddress with malformed nested option = %v", err)
	}
}

func TestMarshalIAAddressRequiresIPv6(t *testing.T) {
	if _, err := MarshalIAAddress(IAAddress{Address: netip.MustParseAddr("192.0.2.1")}); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("MarshalIAAddress IPv4 error = %v, want ErrMalformedPacket", err)
	}
	if _, err := MarshalIdentityAssociation(IdentityAssociation{Options: []Option{{Code: 1, Data: make([]byte, 65536)}}}); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("MarshalIdentityAssociation oversized option error = %v, want ErrMalformedPacket", err)
	}
	largeOption := []Option{{Code: 1, Data: make([]byte, 65520)}}
	if _, err := MarshalIdentityAssociation(IdentityAssociation{Options: largeOption}); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("MarshalIdentityAssociation oversized body error = %v, want ErrMalformedPacket", err)
	}
	if _, err := MarshalIAAddress(IAAddress{Address: netip.MustParseAddr("2001:db8::1"), Options: largeOption}); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("MarshalIAAddress oversized body error = %v, want ErrMalformedPacket", err)
	}
}
