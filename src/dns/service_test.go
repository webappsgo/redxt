package dns

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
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

func TestDo53PreservesReceivedWireImageForUDPAndTCP(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := packetConn.LocalAddr().(*net.UDPAddr).Port
	tcpListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		_ = packetConn.Close()
		t.Fatal(err)
	}
	seen := make(chan []byte, 2)
	handler := mdns.HandlerFunc(func(writer mdns.ResponseWriter, request *mdns.Msg) {
		seen <- takeReceivedDNSWire(writer.RemoteAddr(), request.Id)
		response := new(mdns.Msg)
		response.SetReply(request)
		_ = writer.WriteMsg(response)
	})
	service, err := StartDo53WithListeners(packetConn, tcpListener, handler)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			request := query("wire.example.test", mdns.TypeA)
			request.Id = 0x2931
			want, err := request.Pack()
			if err != nil {
				t.Fatal(err)
			}
			client := &mdns.Client{Net: network, Timeout: time.Second}
			if _, _, err := client.Exchange(request, address); err != nil {
				t.Fatal(err)
			}
			if got := <-seen; !bytes.Equal(got, want) {
				t.Fatalf("captured wire image = %x, want %x", got, want)
			}
		})
	}
}

func TestDo53RecursesThroughIterativeResolverOverUDPAndTCP(t *testing.T) {
	var packetConn net.PacketConn
	var tcpListener net.Listener
	for range 10 {
		candidatePacketConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		candidatePort := candidatePacketConn.LocalAddr().(*net.UDPAddr).Port
		candidateListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(candidatePort)))
		if err == nil {
			packetConn, tcpListener = candidatePacketConn, candidateListener
			break
		}
		_ = candidatePacketConn.Close()
	}
	if packetConn == nil || tcpListener == nil {
		t.Fatal("could not bind matching local UDP/TCP listeners")
	}

	rootAddress := netip.MustParseAddr("198.41.0.4")
	rootHints := &RootHintsManager{servers: []RootServer{{Name: "a.root-servers.net.", Addresses: []netip.Addr{rootAddress}}}}
	resolver := newIterativeResolver(rootHints, func(_ context.Context, request *mdns.Msg, server netip.Addr) (*mdns.Msg, error) {
		if server != rootAddress {
			return nil, fmt.Errorf("unexpected resolver target %s", server)
		}
		question := request.Question[0]
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Authoritative = true
		if question.Qtype == mdns.TypeNS {
			response.Answer = []mdns.RR{&mdns.NS{
				Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300},
				Ns:  "ns.onion.",
			}}
			return response, nil
		}
		response.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300},
			A:   net.ParseIP("192.0.2.23").To4(),
		}}
		return response, nil
	}, nil)
	acl, err := NewRecursionACL([]string{"any"})
	if err != nil {
		t.Fatal(err)
	}
	authoritative := NewAuthoritativeWithSource(testZoneSource{})
	authoritative.SetRecursiveResolver(resolver.Resolve, acl)

	service, err := StartDo53WithListeners(packetConn, tcpListener, authoritative.Handler())
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			_ = service.Shutdown()
		}
	})
	port := packetConn.LocalAddr().(*net.UDPAddr).Port
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for _, test := range []struct {
		network string
		name    string
	}{
		{network: "udp", name: "udp-host.onion."},
		{network: "tcp", name: "tcp-host.onion."},
	} {
		t.Run(test.network, func(t *testing.T) {
			client := &mdns.Client{Net: test.network, Timeout: time.Second}
			response, _, err := client.Exchange(query(test.name, mdns.TypeA), address)
			if err != nil {
				t.Fatal(err)
			}
			if response.Rcode != mdns.RcodeSuccess || !response.RecursionAvailable || response.Authoritative || response.AuthenticatedData || len(response.Answer) != 1 {
				t.Fatalf("recursive response = %#v; want successful non-authoritative answer with RA and no AD", response)
			}
			answer, ok := response.Answer[0].(*mdns.A)
			if !ok || !answer.A.Equal(net.ParseIP("192.0.2.23")) {
				t.Fatalf("recursive answer = %#v; want 192.0.2.23", response.Answer)
			}
		})
	}
	if err := service.Shutdown(); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	stopped = true
}
