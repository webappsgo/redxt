package dhcpv4

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
)

func TestParsePacketDecodesHeaderConcatenatedOptionsAndOverload(t *testing.T) {
	data := make([]byte, 240)
	data[0], data[1], data[2] = 1, 1, 6
	binary.BigEndian.PutUint32(data[4:8], 0x12345678)
	copy(data[28:34], []byte{0, 1, 2, 3, 4, 5})
	copy(data[236:240], cookie[:])
	data = append(data, OptionOverload, 1, OverloadFile|OverloadSName,
		53, 1, 1,
		OptionEnd)
	data[108], data[109], data[110], data[111] = 12, 2, 0xaa, 0xbb
	data[112] = OptionEnd
	data[44], data[45], data[46], data[47] = 12, 1, 0xcc, OptionEnd
	packet, err := ParsePacket(data)
	if err != nil {
		t.Fatal(err)
	}
	if packet.Op != 1 || packet.HType != 1 || packet.HLen != 6 || packet.XID != 0x12345678 {
		t.Fatalf("decoded header = %+v", packet)
	}
	if got := packet.Options[12]; string(got) != string([]byte{0xaa, 0xbb, 0xcc}) {
		t.Fatalf("concatenated option 12 = %x", got)
	}
	if got := packet.Options[53]; len(got) != 1 || got[0] != 1 {
		t.Fatalf("message type option = %x", got)
	}
	if !net.IP(packet.CIAddr).Equal(net.IPv4zero) {
		t.Fatalf("ciaddr = %v", packet.CIAddr)
	}
}

func TestClientIdentifierPreservesRFC2132OptionAndFallsBackToHardwareAddress(t *testing.T) {
	optionID := Packet{Options: map[byte][]byte{OptionClientID: {0, 1, 2, 0xff}}}
	got, err := optionID.ClientIdentifier()
	if err != nil || got != "cid:000102ff" {
		t.Fatalf("ClientIdentifier() = %q, %v; want lossless option encoding", got, err)
	}
	if len(got) > MaxClientIdentifierLength {
		t.Fatalf("client identifier length = %d, maximum = %d", len(got), MaxClientIdentifierLength)
	}

	hardwareID := Packet{HType: 1, HLen: 6, CHAddr: []byte{0, 1, 2, 0xaa, 0xbb, 0xff}}
	got, err = hardwareID.ClientIdentifier()
	if err != nil || got != "hw:01:000102aabbff" {
		t.Fatalf("ClientIdentifier() fallback = %q, %v", got, err)
	}

	if _, err := (Packet{Options: map[byte][]byte{OptionClientID: {}}}).ClientIdentifier(); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("empty option 61 error = %v, want malformed packet", err)
	}
	if _, err := (Packet{}).ClientIdentifier(); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("missing client identity error = %v, want malformed packet", err)
	}
}

func TestParsePacketRejectsMalformedFraming(t *testing.T) {
	valid := make([]byte, 241)
	copy(valid[236:240], cookie[:])
	valid[240] = OptionEnd
	badCookie := append([]byte(nil), valid...)
	badCookie[236] = 0
	tests := []struct {
		name string
		data []byte
	}{
		{name: "short packet", data: valid[:239]},
		{name: "bad cookie", data: badCookie},
		{name: "missing end", data: append(append([]byte(nil), valid[:240]...), 53, 1, 1)},
		{name: "truncated option", data: append(append([]byte(nil), valid[:240]...), 53, 2, 1, OptionEnd)},
		{name: "invalid hardware length", data: func() []byte { out := append([]byte(nil), valid...); out[2] = 17; return out }()},
		{name: "invalid overload", data: func() []byte {
			out := append([]byte(nil), valid[:240]...)
			return append(out, OptionOverload, 1, 4, OptionEnd)
		}()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ParsePacket(test.data); !errors.Is(err, ErrMalformedPacket) {
				t.Fatalf("ParsePacket() error = %v, want ErrMalformedPacket", err)
			}
		})
	}
}

func TestMarshalPacketRoundTripsAndFragmentsLongOptions(t *testing.T) {
	longOption := make([]byte, 600)
	for index := range longOption {
		longOption[index] = byte(index % 251)
	}
	want := Packet{
		Op: 2, HType: 1, HLen: 6, XID: 0xaabbccdd,
		YIAddr: net.IPv4(192, 0, 2, 42), CHAddr: []byte{1, 2, 3, 4, 5, 6},
		Options: map[byte][]byte{OptionMessageType: {2}, 12: longOption},
	}
	wire, err := MarshalPacket(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePacket(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got.Op != want.Op || got.XID != want.XID || !got.YIAddr.Equal(want.YIAddr) || string(got.CHAddr[:got.HLen]) != string(want.CHAddr) {
		t.Fatalf("round-tripped header = %+v", got)
	}
	if string(got.Options[12]) != string(longOption) {
		t.Fatalf("round-tripped option length = %d, want %d", len(got.Options[12]), len(longOption))
	}
	messageType, err := got.MessageType()
	if err != nil || messageType != 2 {
		t.Fatalf("MessageType() = %d, %v; want 2, nil", messageType, err)
	}
}

func TestMarshalPacketRejectsInvalidHeaderAndReservedOptions(t *testing.T) {
	for _, packet := range []Packet{
		{Op: 3},
		{Op: 1, HLen: 17},
		{Op: 1, HLen: 1, CHAddr: []byte{1}, Options: map[byte][]byte{OptionEnd: {}}},
		{Op: 1, HLen: 1, CHAddr: []byte{1}, Options: map[byte][]byte{OptionOverload: {1}}},
	} {
		if _, err := MarshalPacket(packet); err == nil {
			t.Errorf("MarshalPacket(%+v) succeeded, want error", packet)
		}
	}
}
