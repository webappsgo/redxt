package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"
	dnsservice "github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/urlvars"
)

type staticHTTP3TLS struct {
	certificate tls.Certificate
}

func (p staticHTTP3TLS) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{p.certificate}}
}

func (staticHTTP3TLS) HTTP01Handler() http.Handler {
	return http.NotFoundHandler()
}

func TestHTTP3ServesHTTPSHandlerAndAdvertisesAltSvc(t *testing.T) {
	port := unusedHTTPSPort(t)
	certificate, roots := makeHTTP3Certificate(t)
	options := testOptions(t)
	options.Config.Server.Port = port
	options.Config.Server.SSL.Enabled = true
	options.TLS = staticHTTP3TLS{certificate: certificate}
	options.URLVars = urlvars.New(urlvars.Options{
		Listen: "127.0.0.1", Port: port, Domain: "example.test",
		HTTPSServing: true, HTTPSPort: port, SkipPublicIPDetection: true,
	})
	options.Routes.Index = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("shared HTTPS handler"))
	})
	options.Routes.DNSQuery = dnsservice.NewDoHHandler(dnsservice.NewAuthoritativeWithSource(nil))

	srv, err := New(options)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown() error = %v", err)
		}
	})

	tlsConfig := &tls.Config{RootCAs: roots, ServerName: "127.0.0.1"}
	transport := &http3.Transport{TLSClientConfig: tlsConfig}
	defer func() { _ = transport.Close() }()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Get("https://127.0.0.1:" + strconv.Itoa(port) + "/")
	if err != nil {
		t.Fatalf("HTTP/3 GET error = %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.ProtoMajor != 3 {
		t.Fatalf("HTTP protocol = %s, want HTTP/3", response.Proto)
	}
	if got := response.Header.Get("Alt-Svc"); got != fmt.Sprintf(`h3=":%d"; ma=2592000`, port) {
		t.Fatalf("HTTP/3 Alt-Svc = %q", got)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read HTTP/3 body: %v", err)
	}
	if string(body) != "shared HTTPS handler" {
		t.Fatalf("HTTP/3 body = %q", body)
	}

	dnsRequest := new(mdns.Msg)
	dnsRequest.SetQuestion("example.com.", mdns.TypeA)
	dnsWire, err := dnsRequest.Pack()
	if err != nil {
		t.Fatalf("pack DoH query: %v", err)
	}
	dohRequest, err := http.NewRequest(http.MethodPost, "https://127.0.0.1:"+strconv.Itoa(port)+"/dns-query", bytes.NewReader(dnsWire))
	if err != nil {
		t.Fatalf("create DoH request: %v", err)
	}
	dohRequest.Header.Set("Content-Type", "application/dns-message")
	dohResponse, err := client.Do(dohRequest)
	if err != nil {
		t.Fatalf("HTTP/3 DoH POST error = %v", err)
	}
	defer func() { _ = dohResponse.Body.Close() }()
	if dohResponse.ProtoMajor != 3 || dohResponse.StatusCode != http.StatusOK || dohResponse.Header.Get("Content-Type") != "application/dns-message" {
		t.Fatalf("HTTP/3 DoH response = %s, status %d, content type %q", dohResponse.Proto, dohResponse.StatusCode, dohResponse.Header.Get("Content-Type"))
	}
	dohWire, err := io.ReadAll(dohResponse.Body)
	if err != nil {
		t.Fatalf("read HTTP/3 DoH response: %v", err)
	}
	dnsAnswer := new(mdns.Msg)
	if err := dnsAnswer.Unpack(dohWire); err != nil || dnsAnswer.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("HTTP/3 DoH DNS response = %#v, unpack error %v; want a valid DNS SERVFAIL", dnsAnswer, err)
	}
}

func TestHTTP3AltSvcOmitsOverlayRequests(t *testing.T) {
	resolver := urlvars.New(urlvars.Options{
		Listen: "127.0.0.1", Port: 8443, Domain: "example.test",
		HTTPSServing: true, HTTPSPort: 8443, OnionAddress: "hidden.onion",
		SkipPublicIPDetection: true,
	})
	handler := http3AltSvcHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), 8443, resolver, func() (string, string) {
		return "hidden.onion", "site.b32.i2p"
	})

	for _, test := range []struct {
		name       string
		url        string
		tls        bool
		wantAltSvc bool
	}{
		{name: "clearnet HTTPS", url: "https://example.test/", tls: true, wantAltSvc: true},
		{name: "plain HTTP", url: "http://example.test/"},
		{name: "Tor onion", url: "http://hidden.onion/"},
		{name: "I2P overlay", url: "https://site.b32.i2p/", tls: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.url, nil)
			if test.tls {
				request.TLS = &tls.ConnectionState{}
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			got := response.Header().Get("Alt-Svc")
			if (got != "") != test.wantAltSvc {
				t.Fatalf("Alt-Svc = %q, want present %t", got, test.wantAltSvc)
			}
		})
	}
}

func unusedHTTPSPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve HTTPS TCP port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	packetConn, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		_ = listener.Close()
		t.Fatalf("reserve HTTP/3 UDP port: %v", err)
	}
	_ = packetConn.Close()
	_ = listener.Close()
	return port
}

func makeHTTP3Certificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate TLS key: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create TLS certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("encode TLS key: %v", err)
	}
	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatalf("load TLS certificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatalf("parse TLS certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return certificate, roots
}
