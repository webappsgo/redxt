package dns

import (
	"net"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDo53ServesUDPAndTCP(t *testing.T) {
	port := 0
	for range 10 {
		packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		candidate := packetConn.LocalAddr().(*net.UDPAddr).Port
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(candidate)))
		_ = packetConn.Close()
		if err == nil {
			_ = listener.Close()
			port = candidate
			break
		}
	}
	if port == 0 {
		t.Fatal("could not reserve a local UDP/TCP port")
	}

	service, err := StartDo53("127.0.0.1", port, testAuthoritative(Record{
		Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true,
	}).Handler())
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			_ = service.Shutdown()
		}
	})

	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			client := &mdns.Client{Net: network, Timeout: time.Second}
			response, _, err := client.Exchange(query("www.example.com", mdns.TypeA), address)
			if err != nil {
				t.Fatal(err)
			}
			if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 1 {
				t.Fatalf("response = %#v, want one successful answer", response)
			}
		})
	}
	if err := service.Shutdown(); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	stopped = true
}
