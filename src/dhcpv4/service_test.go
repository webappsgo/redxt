package dhcpv4

import (
	"context"
	"net"
	"testing"
)

func TestServiceShutdownClosesListener(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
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
		t.Fatalf("Shutdown(): %v", err)
	}
	if _, _, err := listener.ReadFrom(make([]byte, 1)); err == nil {
		t.Fatal("listener remained open after Shutdown")
	}
}

func TestStartRequiresHandlerAndListener(t *testing.T) {
	ctx := context.Background()
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if _, err := Start(ctx, listener, &Server{}); err == nil {
		t.Fatal("Start() accepted a server without a handler")
	}
	if _, err := Start(ctx, nil, &Server{Handler: func(context.Context, Request) (*Packet, error) { return nil, nil }}); err == nil {
		t.Fatal("Start() accepted a nil listener")
	}
}
