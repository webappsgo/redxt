package dhcpv4

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestServerEnablesBroadcastRepliesForDiscover(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for DHCPv4: %v", err)
	}
	handled := make(chan struct{}, 1)
	serveErrors := make(chan error, 1)
	service, err := Start(context.Background(), listener, &Server{
		Handler: func(_ context.Context, _ Request) (*Packet, error) {
			handled <- struct{}{}
			return &Packet{
				YIAddr:  net.ParseIP("192.0.2.25").To4(),
				Options: map[byte][]byte{OptionMessageType: {MessageOffer}},
			}, nil
		},
		OnError: func(err error) { serveErrors <- err },
	})
	if err != nil {
		_ = listener.Close()
		t.Fatalf("start DHCPv4 service: %v", err)
	}
	defer func() {
		if err := service.Shutdown(); err != nil {
			t.Errorf("stop DHCPv4 service: %v", err)
		}
	}()

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen for DHCPv4 client: %v", err)
	}
	defer func() { _ = client.Close() }()
	packet := Packet{
		Op: BOOTPRequest, HType: 1, HLen: 6, XID: 1, Flags: BroadcastFlag,
		CHAddr:  []byte{2, 4, 6, 8, 10, 12},
		Options: map[byte][]byte{OptionMessageType: {MessageDiscover}},
	}
	wire, err := MarshalPacket(packet)
	if err != nil {
		t.Fatalf("encode DHCPDISCOVER: %v", err)
	}
	if _, err := client.WriteToUDP(wire, listener.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("send DHCPDISCOVER: %v", err)
	}
	select {
	case <-handled:
	case err := <-serveErrors:
		t.Fatalf("handle DHCPDISCOVER: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("DHCP server did not handle DHCPDISCOVER")
	}
	select {
	case err := <-serveErrors:
		t.Fatalf("send broadcast DHCP offer: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
}
