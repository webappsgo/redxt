package startup

import (
	"net"
	"os"
	"strconv"
	"testing"

	"github.com/webappsgo/redxt/src/config"
)

func TestBindPrivilegedListenersHandsOffHTTPAndDNS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("binding a privileged test port requires root")
	}
	port := availablePrivilegedTCPPort(t)
	cfg := config.DefaultConfig()
	cfg.Server.Listen = "127.0.0.1"
	cfg.Server.Port = port
	cfg.Server.SSL.Enabled = false
	cfg.Server.SSL.Port = 0
	cfg.DNS.Enabled = true
	cfg.DNS.Address = "127.0.0.1"
	cfg.DNS.Port = port

	listeners, err := bindPrivilegedListeners(cfg)
	if err == nil {
		_ = listeners.close()
		t.Fatal("expected a TCP bind conflict between HTTP and Do53")
	}
	if listeners.http != nil || listeners.dnsUDP != nil || listeners.dnsTCP != nil {
		t.Fatalf("failed bind returned open listeners: %#v", listeners)
	}
	probe, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("TCP listener remained open after bind failure: %v", err)
	}
	_ = probe.Close()
	packet, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("UDP listener remained open after bind failure: %v", err)
	}
	_ = packet.Close()
}

func availablePrivilegedTCPPort(t *testing.T) int {
	t.Helper()
	for port := 1023; port > 0; port-- {
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		packet, packetErr := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		_ = listener.Close()
		if packetErr == nil {
			_ = packet.Close()
			return port
		}
	}
	t.Fatal("no available privileged TCP port")
	return 0
}
