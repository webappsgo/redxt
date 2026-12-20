package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	quic "github.com/quic-go/quic-go"
	reddns "github.com/webappsgo/redxt/src/dns"
)

func TestAgentEncryptedDNSUsesPreboundDoTAndDoQSockets(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "agent.yml")
	certificatePath, keyPath := writeAgentDNSCertificate(t, filepath.Dir(configPath))
	dot, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	doq, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = dot.Close()
		t.Fatal(err)
	}
	store := &agentDNSStore{
		source: newAgentDNSZoneSource(), notifyQueue: make(chan int64, 1),
	}
	store.source.zones[1] = agentDNSZoneState{
		zone:    reddns.Zone{ID: 1, Name: "example.test.", Kind: "secondary", Expire: 3600},
		records: []string{"www.example.test. 60 IN A 192.0.2.10"}, lastSuccess: time.Now().UTC(),
	}
	sockets := &agentDHCPRelaySockets{dot: dot, doq: doq}
	cfg := &Config{DNS: DNSListenerConfig{
		Enabled: true,
		DoT:     DNSProtocolListenerConfig{Enabled: true},
		DoQ:     DNSProtocolListenerConfig{Enabled: true},
		TLS:     DNSTLSConfig{CertFile: filepath.ToSlash(filepath.Join("ssl", filepath.Base(certificatePath))), KeyFile: filepath.ToSlash(filepath.Join("ssl", filepath.Base(keyPath)))},
	}}
	service, err := startAgentEncryptedDNS(cfg, configPath, sockets, store)
	if err != nil {
		_ = sockets.Close()
		t.Fatalf("start encrypted agent DNS: %v", err)
	}
	t.Cleanup(func() {
		if err := service.shutdown(); err != nil {
			t.Errorf("stop encrypted agent DNS: %v", err)
		}
	})
	if sockets.dot != nil || sockets.doq != nil {
		t.Fatal("encrypted DNS services did not take ownership of prebound sockets")
	}

	dotClient := &mdns.Client{Net: "tcp-tls", TLSConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1"}}
	dotQuery := new(mdns.Msg)
	dotQuery.SetQuestion("www.example.test.", mdns.TypeA)
	dotResponse, _, err := dotClient.Exchange(dotQuery, dot.Addr().String())
	if err != nil || len(dotResponse.Answer) != 1 || dotResponse.Answer[0].Header().Rrtype != mdns.TypeA {
		t.Fatalf("DoT response = %#v, err %v; want one A answer", dotResponse, err)
	}

	doqAddress := doq.LocalAddr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	doqConn, err := quic.DialAddr(ctx, doqAddress, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = doqConn.CloseWithError(0, "test complete") }()
	stream, err := doqConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	queryMessage := new(mdns.Msg)
	queryMessage.SetQuestion("www.example.test.", mdns.TypeA)
	query, err := queryMessage.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var requestLength [2]byte
	binary.BigEndian.PutUint16(requestLength[:], uint16(len(query)))
	if _, err := stream.Write(requestLength[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write(query); err != nil {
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
	if len(response.Answer) != 1 || response.Answer[0].Header().Rrtype != mdns.TypeA {
		t.Fatalf("DoQ response = %#v; want one A answer", response)
	}
	state := doqConn.ConnectionState().TLS
	if state.Version != tls.VersionTLS13 || len(state.NegotiatedProtocol) == 0 || state.NegotiatedProtocol != "doq" {
		t.Fatalf("DoQ TLS state = %#v; want TLS 1.3 and ALPN doq", state)
	}
}

func TestLoadAgentDNSTLSConfigRequiresPrivateKeyPermissions(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "agent.yml")
	certPath, keyPath := writeAgentDNSCertificate(t, configDir)
	certName, err := filepath.Rel(configDir, certPath)
	if err != nil {
		t.Fatal(err)
	}
	keyName, err := filepath.Rel(configDir, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := loadAgentDNSTLSConfig(configPath, DNSTLSConfig{
		CertFile: certName, KeyFile: keyName,
	})
	if err != nil || len(loaded.Certificates) != 1 {
		t.Fatalf("loadAgentDNSTLSConfig() = %#v, err %v", loaded, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := loadAgentDNSTLSConfig(configPath, DNSTLSConfig{
			CertFile: certPath, KeyFile: keyPath,
		}); err == nil {
			t.Fatal("accepted a group-readable private key")
		}
	}
	if _, err := loadAgentDNSTLSConfig(configPath, DNSTLSConfig{}); err == nil {
		t.Fatal("accepted missing certificate and private-key paths")
	}
}

func writeAgentDNSCertificate(t *testing.T, configDir string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	sslDir := filepath.Join(configDir, "ssl")
	if err := os.MkdirAll(sslDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(sslDir, "agent.crt")
	keyPath := filepath.Join(sslDir, "agent.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestAgentDNSListenerAddressUsesHostPortFormatting(t *testing.T) {
	if got := agentDNSListenerAddress(DNSProtocolListenerConfig{Address: "[2001:db8::1]", Port: 853}); got != net.JoinHostPort("2001:db8::1", strconv.Itoa(853)) {
		t.Fatalf("agentDNSListenerAddress() = %q", got)
	}
}
