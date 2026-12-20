package dhcpv6

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
)

func TestProcessCopiesTransactionIDAndRoutesClientResponse(t *testing.T) {
	conn := &capturePacketConn{local: &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: ServerPort, Zone: "eth0"}}
	server := &Server{Handler: func(_ context.Context, request Request) (*Packet, error) {
		if request.Packet.TransactionID != 0x123456 {
			t.Fatalf("request transaction ID = %#x", request.Packet.TransactionID)
		}
		if request.PeerIP.String() != "fe80::2%eth0" || request.PeerPort != ClientPort {
			t.Fatalf("request peer = %s:%d", request.PeerIP, request.PeerPort)
		}
		if request.LocalIP.String() != "fe80::1%eth0" {
			t.Fatalf("request local address = %s", request.LocalIP)
		}
		return &Packet{MessageType: MessageAdvertise}, nil
	}}
	request := Packet{MessageType: MessageSolicit, TransactionID: 0x123456}
	peer := &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: ClientPort, Zone: "eth0"}
	if err := server.process(context.Background(), conn, peer, request); err != nil {
		t.Fatal(err)
	}
	response, err := ParsePacket(conn.packet)
	if err != nil {
		t.Fatal(err)
	}
	if response.MessageType != MessageAdvertise || response.TransactionID != request.TransactionID {
		t.Fatalf("response = %#v", response)
	}
	target := conn.target.(*net.UDPAddr)
	if target.IP.String() != "fe80::2" || target.Zone != "eth0" || target.Port != ClientPort {
		t.Fatalf("response target = %v", target)
	}
}

func TestPacketDestinationMetadataReachesHandler(t *testing.T) {
	conn := &capturePacketConn{local: &net.UDPAddr{IP: net.IPv6unspecified, Port: ServerPort}}
	server := &Server{Handler: func(_ context.Context, request Request) (*Packet, error) {
		if request.LocalIP.IsValid() {
			t.Errorf("wildcard listener local IP = %s, want unset", request.LocalIP)
		}
		if request.DestinationIP.String() != "ff02::1:2" || request.InterfaceIndex != 7 {
			t.Errorf("packet destination/interface = %s/%d", request.DestinationIP, request.InterfaceIndex)
		}
		return nil, nil
	}}
	request := Packet{MessageType: MessageInformation, TransactionID: 3}
	peer := &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: ClientPort, Zone: "eth0"}
	if err := server.processWithMetadata(context.Background(), conn, peer, request,
		netip.MustParseAddr("ff02::1:2"), 7); err != nil {
		t.Fatal(err)
	}
}

func TestPacketDestinationMetadataRejectsIPv4MappedAddress(t *testing.T) {
	destination, interfaceIndex := packetDestinationMetadata(&ipv6.ControlMessage{Dst: net.ParseIP("::ffff:192.0.2.1"), IfIndex: 3})
	if destination.IsValid() || interfaceIndex != 3 {
		t.Fatalf("IPv4-mapped destination metadata = %s/%d", destination, interfaceIndex)
	}
	if destination, interfaceIndex := packetDestinationMetadata(nil); destination.IsValid() || interfaceIndex != 0 {
		t.Fatalf("missing control metadata = %s/%d", destination, interfaceIndex)
	}
}

func TestProcessCopiesRelayHeaderAndRoutesToRelayPort(t *testing.T) {
	conn := &capturePacketConn{local: &net.UDPAddr{IP: net.IPv6unspecified, Port: ServerPort}}
	link := netip.MustParseAddr("2001:db8:2::1")
	peerAddress := netip.MustParseAddr("fe80::2")
	server := &Server{Handler: func(_ context.Context, request Request) (*Packet, error) {
		if request.Packet.MessageType != MessageRelayForward {
			t.Fatalf("request message type = %d", request.Packet.MessageType)
		}
		return &Packet{
			MessageType: MessageRelayReply,
			Options: []Option{
				{Code: OptionRelayMsg, Data: []byte{MessageReply, 0, 0, 3}},
				{Code: OptionInterfaceID, Data: []byte("untrusted")},
			},
		}, nil
	}}
	request := Packet{
		MessageType: MessageRelayForward, HopCount: 2, LinkAddress: link, PeerAddress: peerAddress,
		Options: []Option{
			{Code: OptionInterfaceID, Data: []byte("lan-interface-2")},
			{Code: OptionRelayMsg, Data: []byte{MessageSolicit, 0, 0, 3}},
		},
	}
	peer := &net.UDPAddr{IP: net.ParseIP("fe80::10"), Port: ServerPort, Zone: "lan0"}
	if err := server.process(context.Background(), conn, peer, request); err != nil {
		t.Fatal(err)
	}
	response, err := ParsePacket(conn.packet)
	if err != nil {
		t.Fatal(err)
	}
	if response.MessageType != MessageRelayReply || response.HopCount != request.HopCount ||
		response.LinkAddress != link || response.PeerAddress != peerAddress {
		t.Fatalf("relay response header = %#v", response)
	}
	var echoedInterfaceID []byte
	for _, option := range response.Options {
		if option.Code == OptionInterfaceID {
			echoedInterfaceID = option.Data
		}
	}
	if string(echoedInterfaceID) != "lan-interface-2" {
		t.Fatalf("relay reply interface-id = %q, want %q", echoedInterfaceID, "lan-interface-2")
	}
	target := conn.target.(*net.UDPAddr)
	if target.IP.String() != "fe80::10" || target.Zone != "lan0" || target.Port != ServerPort {
		t.Fatalf("relay response target = %v", target)
	}
}

func TestProcessDropsUnexpectedPeerPortBeforeHandler(t *testing.T) {
	called := false
	server := &Server{Handler: func(context.Context, Request) (*Packet, error) {
		called = true
		return &Packet{MessageType: MessageReply}, nil
	}}
	conn := &capturePacketConn{local: &net.UDPAddr{IP: net.IPv6unspecified, Port: ServerPort}}
	request := Packet{MessageType: MessageInformation, TransactionID: 5}
	if err := server.process(context.Background(), conn,
		&net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 9999}, request); err != nil {
		t.Fatal(err)
	}
	if called || conn.packet != nil {
		t.Fatal("request from an unexpected UDP port was processed")
	}
}

func TestProcessDropsServerMessagesAndUnknownTypes(t *testing.T) {
	called := false
	server := &Server{Handler: func(context.Context, Request) (*Packet, error) {
		called = true
		return &Packet{MessageType: MessageReply}, nil
	}}
	conn := &capturePacketConn{local: &net.UDPAddr{IP: net.IPv6unspecified, Port: ServerPort}}
	for _, messageType := range []byte{0, MessageReconfigure, MessageRelayReply, 14, 255} {
		port := ClientPort
		if messageType == MessageRelayReply {
			port = ServerPort
		}
		called = false
		request := Packet{MessageType: messageType, TransactionID: 5}
		if err := server.process(context.Background(), conn,
			&net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: port}, request); err != nil {
			t.Fatalf("message type %d: %v", messageType, err)
		}
		if called || conn.packet != nil {
			t.Errorf("message type %d reached the request handler", messageType)
		}
	}
}

func TestServerListenerAddressLeavesWildcardUnset(t *testing.T) {
	if address := listenerAddress(&net.UDPAddr{IP: net.IPv6unspecified, Port: ServerPort}); address.IsValid() {
		t.Fatalf("wildcard listener address = %s, want invalid address", address)
	}
	if address := listenerAddress(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: ServerPort}); address != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("listener address = %s", address)
	}
}

func TestServiceShutdownClosesListener(t *testing.T) {
	listener, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service, err := Start(ctx, listener, &Server{Handler: func(context.Context, Request) (*Packet, error) {
		return nil, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Shutdown(); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if _, _, err := listener.ReadFrom(make([]byte, 1)); err == nil {
		t.Fatal("listener remained open after shutdown")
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
