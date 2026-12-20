package dhcpv6

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestPacketDUIDReturnsOpaqueClientAndServerIdentifiers(t *testing.T) {
	clientDUID := []byte{0x12, 0x34, 0xff}
	serverDUID := []byte{0x00, 0x04, 0x10, 0x20}
	packet := Packet{Options: []Option{
		{Code: OptionClientID, Data: clientDUID},
		{Code: OptionServerID, Data: serverDUID},
	}}
	gotClient, err := packet.DUID(OptionClientID)
	if err != nil || !bytes.Equal(gotClient, clientDUID) {
		t.Fatalf("client DUID = %x, %v", gotClient, err)
	}
	gotServer, err := packet.DUID(OptionServerID)
	if err != nil || !bytes.Equal(gotServer, serverDUID) {
		t.Fatalf("server DUID = %x, %v", gotServer, err)
	}
	gotClient[0] = 0
	if clientDUID[0] != 0x12 {
		t.Fatal("DUID result aliases packet option storage")
	}
}

func TestPacketDUIDRejectsMissingDuplicateAndInvalidOptions(t *testing.T) {
	tests := []struct {
		name    string
		options []Option
		code    uint16
	}{
		{name: "missing", code: OptionClientID},
		{name: "duplicate", code: OptionClientID, options: []Option{
			{Code: OptionClientID, Data: []byte{0, 1, 2}},
			{Code: OptionClientID, Data: []byte{0, 1, 3}},
		}},
		{name: "too short", code: OptionClientID, options: []Option{{Code: OptionClientID, Data: []byte{0, 1}}}},
		{name: "too long", code: OptionServerID, options: []Option{{Code: OptionServerID, Data: make([]byte, MaxDUIDLength+1)}}},
		{name: "not a DUID option", code: OptionIANA},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := (Packet{Options: test.options}).DUID(test.code); !errors.Is(err, ErrMalformedPacket) {
				t.Fatalf("DUID() error = %v, want ErrMalformedPacket", err)
			}
		})
	}
}

func TestIdentityAssociationClientIdentifierIsCanonicalAndBounded(t *testing.T) {
	association := IdentityAssociation{IAID: 0x1234abcd}
	got, err := association.ClientIdentifier([]byte{0x00, 0x03, 0xaa, 0xbb})
	if err != nil {
		t.Fatal(err)
	}
	if got != "duid:0003aabb:iaid:1234abcd" {
		t.Fatalf("client identifier = %q", got)
	}
	maximum, err := association.ClientIdentifier(make([]byte, MaxDUIDLength))
	if err != nil {
		t.Fatal(err)
	}
	if len(maximum) > 514 || strings.ToLower(maximum) != maximum {
		t.Fatalf("maximum DUID client identifier length/case = %d/%q", len(maximum), maximum)
	}
	if _, err := association.ClientIdentifier([]byte{0, 1}); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("short DUID error = %v, want ErrMalformedPacket", err)
	}
}
