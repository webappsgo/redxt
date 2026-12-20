package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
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

func TestDoTMatchesRegisteredClientCertificateFingerprint(t *testing.T) {
	port, err := availableTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	serverCertificate := testTLSCertificate(t)
	clientCertificate := testTLSCertificate(t)
	fingerprintBytes := sha256.Sum256(clientCertificate.Certificate[0])
	fingerprint := hex.EncodeToString(fingerprintBytes[:])
	authoritative := testAuthoritative(Record{Name: "www", Type: "A", Class: "IN", TTL: 30, RData: "192.0.2.10", Healthy: true})
	var authenticated string
	authoritative.SetDNSClientCertificateAuthenticator(func(_ context.Context, presented string) (string, bool, error) {
		if presented != fingerprint {
			return "", false, nil
		}
		authenticated = presented
		return "dns_client_1", true, nil
	})
	service, err := StartDoT("127.0.0.1", port, authoritative.Handler(), &tls.Config{Certificates: []tls.Certificate{serverCertificate}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	queryWithCertificate := func(certificate tls.Certificate) *mdns.Msg {
		client := &mdns.Client{Net: "tcp-tls", Timeout: time.Second, TLSConfig: &tls.Config{
			InsecureSkipVerify: true, NextProtos: []string{"dot"}, Certificates: []tls.Certificate{certificate},
		}}
		response, _, err := client.Exchange(query("www.example.com", mdns.TypeA), address)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	if response := queryWithCertificate(clientCertificate); response.Rcode != mdns.RcodeSuccess || authenticated != fingerprint {
		t.Fatalf("registered DoT certificate response = %+v; authenticated fingerprint=%q", response, authenticated)
	}
	if response := queryWithCertificate(testTLSCertificate(t)); response.Rcode != mdns.RcodeRefused {
		t.Fatalf("unregistered DoT certificate response rcode = %d, want REFUSED", response.Rcode)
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
