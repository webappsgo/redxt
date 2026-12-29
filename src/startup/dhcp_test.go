package startup

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

type dhcpProtocolCall struct {
	service string
	stream  string
	level   slog.Level
	message string
}

type dhcpProtocolCapture struct {
	calls []dhcpProtocolCall
}

func (c *dhcpProtocolCapture) Protocol(service, stream string, level slog.Level, message string, _ ...slog.Attr) {
	c.calls = append(c.calls, dhcpProtocolCall{service: service, stream: stream, level: level, message: message})
}

func TestDHCPServerDUIDIsStableAndValidUUIDType(t *testing.T) {
	first := dhcpServerDUID("node-one")
	second := dhcpServerDUID("node-one")
	other := dhcpServerDUID("node-two")
	if len(first) != 18 || first[0] != 0 || first[1] != 4 {
		t.Fatalf("DUID = %x, want an 18-byte DUID-UUID", first)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("same node identity produced different DUIDs")
	}
	if bytes.Equal(first, other) {
		t.Fatal("different node identities produced the same DUID")
	}
	if first[8]>>4 != 5 || first[10]>>6 != 2 {
		t.Fatalf("UUID version/variant bits are invalid: %x", first[2:])
	}
}

func TestConfiguredDHCPServerDUIDPreservesOperatorValue(t *testing.T) {
	got, err := configuredDHCPServerDUID("0004aabb", "node-one")
	if err != nil || !bytes.Equal(got, []byte{0, 4, 0xaa, 0xbb}) {
		t.Fatalf("configured DUID = %x, %v", got, err)
	}
	if _, err := configuredDHCPServerDUID("01", "node-one"); err == nil {
		t.Fatal("short configured DUID was accepted")
	}
}

func TestConfiguredDHCPServerAddressRequiresExplicitUsableFamilyAddress(t *testing.T) {
	if got := configuredDHCPServerAddress("", "ipv4"); got.IsValid() {
		t.Fatalf("missing IPv4 advertised address = %s, want invalid", got)
	}
	if got := configuredDHCPServerAddress("0.0.0.0", "ipv4"); got.IsValid() {
		t.Fatalf("wildcard IPv4 advertised address = %s, want invalid", got)
	}
	if got := configuredDHCPServerAddress("2001:db8::1", "ipv4"); got.IsValid() {
		t.Fatalf("wrong-family advertised address = %s, want invalid", got)
	}
	if got := configuredDHCPServerAddress("192.168.4.1", "ipv4"); got != netip.MustParseAddr("192.168.4.1") {
		t.Fatalf("valid IPv4 advertised address = %s", got)
	}
}

func TestLoggedDHCPHandlersRecordSuccessAndDroppedRequests(t *testing.T) {
	capture := &dhcpProtocolCapture{}
	v4 := loggedDHCPv4Handler(capture, func(context.Context, dhcpv4.Request) (*dhcpv4.Packet, error) {
		return &dhcpv4.Packet{Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageOffer}}}, nil
	})
	response, err := v4(context.Background(), dhcpv4.Request{Packet: dhcpv4.Packet{Options: map[byte][]byte{dhcpv4.OptionMessageType: {dhcpv4.MessageDiscover}}}})
	if err != nil || response == nil || len(capture.calls) != 1 || capture.calls[0].service != "dhcp" || capture.calls[0].stream != "transactions" {
		t.Fatalf("DHCPv4 logging result=%+v calls=%+v err=%v", response, capture.calls, err)
	}
	v6 := loggedDHCPv6Handler(capture, func(context.Context, dhcpv6.Request) (*dhcpv6.Packet, error) {
		return nil, nil
	})
	_, err = v6(context.Background(), dhcpv6.Request{Packet: dhcpv6.Packet{MessageType: dhcpv6.MessageSolicit}})
	if err != nil || len(capture.calls) != 2 || capture.calls[1].stream != "errors" || capture.calls[1].level != slog.LevelWarn {
		t.Fatalf("DHCPv6 drop logging calls=%+v err=%v", capture.calls, err)
	}
}
