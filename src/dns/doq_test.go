package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
)

func TestDoQServesDNSOverQUICAndKeepsTLSConfigIsolated(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := packetConn.LocalAddr().(*net.UDPAddr).Port
	_ = packetConn.Close()

	certificate := testTLSCertificate(t)
	httpsConfig := &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2", "http/1.1"}}
	service, err := StartDoQ("127.0.0.1", port, testAuthoritative(Record{
		Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true,
	}).Handler(), httpsConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	conn, err := quic.DialAddr(ctx, address, &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"doq"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.CloseWithError(0, "test complete") }()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	request, err := query("www.example.com", mdns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	var requestLength [2]byte
	binary.BigEndian.PutUint16(requestLength[:], uint16(len(request)))
	if _, err := stream.Write(requestLength[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write(request); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	var responseLength [2]byte
	if _, err := io.ReadFull(stream, responseLength[:]); err != nil {
		t.Fatal(err)
	}
	responseWire := make([]byte, binary.BigEndian.Uint16(responseLength[:]))
	if _, err := io.ReadFull(stream, responseWire); err != nil {
		t.Fatal(err)
	}
	response := new(mdns.Msg)
	if err := response.Unpack(responseWire); err != nil {
		t.Fatal(err)
	}
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatalf("response = %#v, want one successful answer", response)
	}
	if len(httpsConfig.NextProtos) != 2 || httpsConfig.NextProtos[0] != "h2" {
		t.Fatalf("source TLS ALPN = %v, want HTTPS protocols unchanged", httpsConfig.NextProtos)
	}
}
