package dns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDoTServesDNSOverTLSAndKeepsTLSConfigIsolated(t *testing.T) {
	port, err := availableTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	certificate := testTLSCertificate(t)
	httpsConfig := &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2", "http/1.1"}}
	service, err := StartDoT("127.0.0.1", port, testAuthoritative(Record{
		Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true,
	}).Handler(), httpsConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })

	client := &mdns.Client{
		Net:     "tcp-tls",
		Timeout: time.Second,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"dot"},
		},
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	response, _, err := client.Exchange(query("www.example.com", mdns.TypeA), address)
	if err != nil {
		t.Fatal(err)
	}
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatalf("response = %#v, want one successful answer", response)
	}
	if len(httpsConfig.NextProtos) != 2 || httpsConfig.NextProtos[0] != "h2" {
		t.Fatalf("source TLS ALPN = %v, want HTTPS protocols unchanged", httpsConfig.NextProtos)
	}
}

func availableTCPPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().(*net.TCPAddr).Port, nil
}

func testTLSCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: &template}
}
