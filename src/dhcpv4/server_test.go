package dhcpv4

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

func TestResponseTargetFollowsRelayClientAndBroadcastFields(t *testing.T) {
	tests := []struct {
		name     string
		request  Packet
		response Packet
		wantIP   string
		wantPort int
	}{
		{
			name:     "relay agent",
			request:  Packet{GIAddr: net.IPv4(192, 0, 2, 1)},
			response: Packet{}, wantIP: "192.0.2.1", wantPort: DHCPServerPort,
		},
		{
			name:     "renewal client address",
			request:  Packet{CIAddr: net.IPv4(192, 0, 2, 20)},
			response: Packet{}, wantIP: "192.0.2.20", wantPort: DHCPClientPort,
		},
		{
			name:     "broadcast flag",
			request:  Packet{Flags: BroadcastFlag},
			response: Packet{YIAddr: net.IPv4(192, 0, 2, 20)}, wantIP: "255.255.255.255", wantPort: DHCPClientPort,
		},
		{
			name:     "offered address",
			request:  Packet{},
			response: Packet{YIAddr: net.IPv4(192, 0, 2, 20), Options: map[byte][]byte{OptionMessageType: {2}}},
			wantIP:   "192.0.2.20", wantPort: DHCPClientPort,
		},
		{
			name:     "nak broadcast",
			request:  Packet{},
			response: Packet{YIAddr: net.IPv4(192, 0, 2, 20), Options: map[byte][]byte{OptionMessageType: {6}}},
			wantIP:   "255.255.255.255", wantPort: DHCPClientPort,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			target, ok := responseTarget(test.request, test.response).(*net.UDPAddr)
			if !ok || target.IP.String() != test.wantIP || target.Port != test.wantPort {
				t.Fatalf("responseTarget() = %v, want %s:%d", target, test.wantIP, test.wantPort)
			}
		})
	}
}

func TestProcessCopiesTransactionIdentityAndRoutesReply(t *testing.T) {
	conn := &capturePacketConn{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: DHCPServerPort}}
	server := &Server{Handler: func(_ context.Context, request Request) (*Packet, error) {
		if request.Packet.XID != 0x12345678 {
			t.Fatalf("handler XID = %#x", request.Packet.XID)
		}
		if request.PeerIP.String() != "192.0.2.99" || request.PeerPort != 1068 {
			t.Fatalf("handler peer = %v:%d", request.PeerIP, request.PeerPort)
		}
		if request.LocalIP.String() != "192.0.2.10" {
			t.Fatalf("handler local address = %v", request.LocalIP)
		}
		return &Packet{
			YIAddr:  net.IPv4(192, 0, 2, 40),
			Options: map[byte][]byte{OptionMessageType: {2}},
		}, nil
	}}
	request := Packet{
		Op: BOOTPRequest, HType: 1, HLen: 6, XID: 0x12345678,
		Flags: BroadcastFlag, CHAddr: []byte{1, 2, 3, 4, 5, 6},
		CIAddr: net.IPv4zero, GIAddr: net.IPv4zero,
		Options: map[byte][]byte{OptionMessageType: {1}},
	}
	if err := server.process(context.Background(), conn, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 99), Port: 1068}, request); err != nil {
		t.Fatal(err)
	}
	decoded, err := ParsePacket(conn.packet)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Op != BOOTPReply || decoded.XID != request.XID || decoded.HLen != request.HLen || string(decoded.CHAddr[:decoded.HLen]) != string(request.CHAddr) {
		t.Fatalf("response identity = %+v", decoded)
	}
	if target := conn.target.(*net.UDPAddr); target.IP.String() != "255.255.255.255" || target.Port != DHCPClientPort {
		t.Fatalf("response target = %v", target)
	}
}

func TestListenerAddressDoesNotInferWildcardDestination(t *testing.T) {
	if address := listenerAddress(&net.UDPAddr{IP: net.IPv4zero, Port: DHCPServerPort}); address != nil {
		t.Fatalf("wildcard listener address = %v, want nil", address)
	}
	if address := listenerAddress(&net.UDPAddr{IP: net.IPv6unspecified, Port: DHCPServerPort}); address != nil {
		t.Fatalf("IPv6 wildcard listener address = %v, want nil", address)
	}
}

func TestPacketDestinationMetadataReachesHandlerWithoutChangingWildcardLocalIP(t *testing.T) {
	conn := &capturePacketConn{local: &net.UDPAddr{IP: net.IPv4zero, Port: DHCPServerPort}}
	server := &Server{Handler: func(_ context.Context, request Request) (*Packet, error) {
		if request.LocalIP != nil {
			t.Errorf("wildcard listener local IP = %v, want unset", request.LocalIP)
		}
		if request.DestinationIP.String() != "255.255.255.255" || request.InterfaceIndex != 7 {
			t.Errorf("packet destination/interface = %v/%d", request.DestinationIP, request.InterfaceIndex)
		}
		return nil, nil
	}}
	request := Packet{Op: BOOTPRequest, HType: 1, HLen: 6, CHAddr: []byte{1, 2, 3, 4, 5, 6},
		Options: map[byte][]byte{OptionMessageType: {1}}}
	if err := server.processWithMetadata(context.Background(), conn,
		&net.UDPAddr{IP: net.IPv4(192, 0, 2, 5), Port: DHCPServerPort}, request,
		net.IPv4bcast, 7); err != nil {
		t.Fatal(err)
	}
}

func TestPacketDestinationMetadataCopiesAndHandlesMissingControl(t *testing.T) {
	destination, interfaceIndex := packetDestinationMetadata(&ipv4.ControlMessage{Dst: net.IPv4bcast, IfIndex: 3})
	if destination.String() != "255.255.255.255" || interfaceIndex != 3 {
		t.Fatalf("packetDestinationMetadata() = %v/%d", destination, interfaceIndex)
	}
	if destination, interfaceIndex := packetDestinationMetadata(nil); destination != nil || interfaceIndex != 0 {
		t.Fatalf("missing control metadata = %v/%d", destination, interfaceIndex)
	}
}

func TestProcessDHCPNAKClearsClientAddressAndCopiesSeconds(t *testing.T) {
	conn := &capturePacketConn{local: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: DHCPServerPort}}
	server := &Server{Handler: func(context.Context, Request) (*Packet, error) {
		return &Packet{Options: map[byte][]byte{OptionMessageType: {6}}}, nil
	}}
	request := Packet{
		Op: BOOTPRequest, HType: 1, HLen: 6, Secs: 19, XID: 77,
		CIAddr: net.IPv4(192, 0, 2, 44), CHAddr: []byte{1, 2, 3, 4, 5, 6},
		Options: map[byte][]byte{OptionMessageType: {3}},
	}
	if err := server.process(context.Background(), conn, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 44), Port: DHCPClientPort}, request); err != nil {
		t.Fatal(err)
	}
	decoded, err := ParsePacket(conn.packet)
	if err != nil {
		t.Fatal(err)
	}
	if !isIPv4Zero(decoded.CIAddr) || !isIPv4Zero(decoded.YIAddr) || decoded.Secs != request.Secs {
		t.Fatalf("DHCPNAK fields: ciaddr=%v yiaddr=%v secs=%d", decoded.CIAddr, decoded.YIAddr, decoded.Secs)
	}
	if target := conn.target.(*net.UDPAddr); !target.IP.Equal(net.IPv4bcast) || target.Port != DHCPClientPort {
		t.Fatalf("DHCPNAK target = %v", target)
	}
}

type capturePacketConn struct {
	packet []byte
	target net.Addr
	local  net.Addr
}

func (c *capturePacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, nil }
func (c *capturePacketConn) WriteTo(packet []byte, target net.Addr) (int, error) {
	c.packet = append([]byte(nil), packet...)
	c.target = target
	return len(packet), nil
}
func (c *capturePacketConn) Close() error                     { return nil }
func (c *capturePacketConn) LocalAddr() net.Addr              { return c.local }
func (c *capturePacketConn) SetDeadline(time.Time) error      { return nil }
func (c *capturePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *capturePacketConn) SetWriteDeadline(time.Time) error { return nil }
