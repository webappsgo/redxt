package tftp

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServiceShutdownClosesListenerAndAssets(t *testing.T) {
	assetDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetDir, "boot.bin"), []byte("boot"), 0o600); err != nil {
		t.Fatal(err)
	}
	assets, err := OpenAssetRoot(assetDir)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = assets.Close()
		t.Fatal(err)
	}
	service, err := Start(context.Background(), listener, &Server{Assets: assets})
	if err != nil {
		_ = listener.Close()
		_ = assets.Close()
		t.Fatal(err)
	}

	shutdown := make(chan error, 1)
	go func() { shutdown <- service.Shutdown() }()
	select {
	case err := <-shutdown:
		if err != nil {
			t.Fatalf("Shutdown() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown() did not stop the listener")
	}
	if _, err := assets.Open("boot.bin"); err == nil {
		t.Fatal("asset root remained open after shutdown")
	}
}

func TestServiceReportsUnexpectedListenerExit(t *testing.T) {
	assetDir := t.TempDir()
	assets, err := OpenAssetRoot(assetDir)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = assets.Close()
		t.Fatal(err)
	}
	service, err := Start(context.Background(), listener, &Server{Assets: assets})
	if err != nil {
		_ = listener.Close()
		_ = assets.Close()
		t.Fatal(err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-service.Errors:
		if err == nil {
			t.Fatal("listener error channel returned nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("unexpected listener exit was not reported")
	}
	if err := service.Shutdown(); err == nil {
		t.Fatal("Shutdown() did not preserve the listener failure")
	}
}

func TestServiceAppliesSourcePolicyChangesWithoutRestart(t *testing.T) {
	assetDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(assetDir, "boot.bin"), []byte("boot"), 0o600); err != nil {
		t.Fatal(err)
	}
	assets, err := OpenAssetRoot(assetDir)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = assets.Close()
		t.Fatal(err)
	}
	server := &Server{Assets: assets, Policy: SourcePolicy{}}
	service, err := Start(context.Background(), listener, server)
	if err != nil {
		_ = listener.Close()
		_ = assets.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	client := openTFTPTestClient(t)
	request := encodeRequest(requestRead, "boot.bin", "octet", nil)
	if _, err := client.WriteTo(request, listener.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.ReadFrom(make([]byte, 64)); err == nil {
		t.Fatal("default policy allowed a loopback client")
	}

	policy, err := ParseSourcePolicy([]string{"all"})
	if err != nil {
		t.Fatal(err)
	}
	service.SetPolicy(policy)
	if _, err := client.WriteTo(request, listener.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	packet, _ := readTFTPTestPacket(t, client)
	if len(packet) < 4 || binary.BigEndian.Uint16(packet[:2]) != dataOpcode || string(packet[4:]) != "boot" {
		t.Fatalf("response after policy update = %v, want boot data", packet)
	}
}
