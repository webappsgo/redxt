package dhcpv6

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestLiveUDPClientContinuesWithSecondaryAfterPrimaryStops(t *testing.T) {
	primaryConn, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("bind primary DHCPv6 listener: %v", err)
	}
	secondaryConn, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		_ = primaryConn.Close()
		t.Fatalf("bind secondary DHCPv6 listener: %v", err)
	}
	client, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: ClientPort})
	if err != nil {
		_ = primaryConn.Close()
		_ = secondaryConn.Close()
		t.Skipf("bind DHCPv6 client port %d: %v", ClientPort, err)
	}
	defer func() { _ = client.Close() }()

	primary, err := Start(context.Background(), primaryConn, &Server{Handler: func(_ context.Context, request Request) (*Packet, error) {
		if request.Packet.MessageType != MessageSolicit {
			return nil, nil
		}
		return &Packet{MessageType: MessageAdvertise}, nil
	}})
	if err != nil {
		_ = secondaryConn.Close()
		_ = client.Close()
		t.Fatalf("start primary DHCPv6 listener: %v", err)
	}
	secondary, err := Start(context.Background(), secondaryConn, &Server{Handler: func(_ context.Context, request Request) (*Packet, error) {
		if request.Packet.MessageType != MessageRequest {
			return nil, nil
		}
		return &Packet{MessageType: MessageReply}, nil
	}})
	if err != nil {
		_ = primary.Shutdown()
		_ = client.Close()
		t.Fatalf("start secondary DHCPv6 listener: %v", err)
	}
	defer func() {
		if err := secondary.Shutdown(); err != nil {
			t.Errorf("stop secondary DHCPv6 listener: %v", err)
		}
	}()

	for _, exchange := range []struct {
		server      net.Addr
		messageType byte
		response    byte
		xid         uint32
	}{
		{server: primaryConn.LocalAddr(), messageType: MessageSolicit, response: MessageAdvertise, xid: 1},
		{server: secondaryConn.LocalAddr(), messageType: MessageRequest, response: MessageReply, xid: 2},
	} {
		if exchange.messageType == MessageRequest {
			if err := primary.Shutdown(); err != nil {
				t.Fatalf("stop primary before failover: %v", err)
			}
		}
		wire, err := MarshalPacket(Packet{MessageType: exchange.messageType, TransactionID: exchange.xid})
		if err != nil {
			t.Fatalf("encode DHCPv6 client packet: %v", err)
		}
		if err := client.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("set DHCPv6 client write deadline: %v", err)
		}
		if _, err := client.WriteToUDP(wire, exchange.server.(*net.UDPAddr)); err != nil {
			t.Fatalf("send DHCPv6 message type %d: %v", exchange.messageType, err)
		}
		if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("set DHCPv6 client read deadline: %v", err)
		}
		buffer := make([]byte, MaxUDPPayload)
		length, _, err := client.ReadFromUDP(buffer)
		if err != nil {
			t.Fatalf("receive DHCPv6 response type %d: %v", exchange.response, err)
		}
		response, err := ParsePacket(buffer[:length])
		if err != nil || response.MessageType != exchange.response || response.TransactionID != exchange.xid {
			t.Fatalf("DHCPv6 response = %#v, error %v; want type=%d xid=%d",
				response, err, exchange.response, exchange.xid)
		}
	}
}
