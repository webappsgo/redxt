package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/common/i18n"
	redns "github.com/webappsgo/redxt/src/dns"
)

func TestParseDNSUpdateScriptBuildsRFC2136Sections(t *testing.T) {
	script := `server 127.0.0.1 5353
zone example.test.
prereq yxdomain existing.example.test.
prereq nxdomain absent.example.test.
prereq yxrrset existing.example.test. A
prereq nxrrset absent.example.test. TXT
prereq yxrrset existing.example.test. TXT "value with # mark"
update add new.example.test. 120 IN A 192.0.2.20
update delete old.example.test.
update delete existing.example.test. AAAA
update delete existing.example.test. A 192.0.2.10
send
`
	batches, err := parseDNSUpdateScript(strings.NewReader(script), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 1 || batches[0].server != "127.0.0.1:5353" {
		t.Fatalf("parsed batches = %#v", batches)
	}
	message := batches[0].message
	if message.Opcode != mdns.OpcodeUpdate || len(message.Question) != 1 || message.Question[0].Name != "example.test." {
		t.Fatalf("update zone question = %#v", message.Question)
	}
	if len(message.Answer) != 5 || len(message.Ns) != 4 {
		t.Fatalf("update sections contain %d prerequisites and %d operations", len(message.Answer), len(message.Ns))
	}
	checks := []struct {
		record mdns.RR
		class  uint16
		typ    uint16
	}{
		{message.Answer[0], mdns.ClassANY, mdns.TypeANY},
		{message.Answer[1], mdns.ClassNONE, mdns.TypeANY},
		{message.Answer[2], mdns.ClassANY, mdns.TypeA},
		{message.Answer[3], mdns.ClassNONE, mdns.TypeTXT},
		{message.Answer[4], mdns.ClassINET, mdns.TypeTXT},
		{message.Ns[0], mdns.ClassINET, mdns.TypeA},
		{message.Ns[1], mdns.ClassANY, mdns.TypeANY},
		{message.Ns[2], mdns.ClassANY, mdns.TypeAAAA},
		{message.Ns[3], mdns.ClassNONE, mdns.TypeA},
	}
	for index, check := range checks {
		if check.record.Header().Class != check.class || check.record.Header().Rrtype != check.typ {
			t.Errorf("record %d class/type = %d/%d, want %d/%d", index, check.record.Header().Class, check.record.Header().Rrtype, check.class, check.typ)
		}
	}
}

func TestDNSUpdateTCPFlagUsesSharedBooleanValues(t *testing.T) {
	options, _, err := parseDNSUpdateOptions([]string{"--tcp=affirmative"})
	if err != nil || options.network != "tcp" {
		t.Fatalf("extended TCP flag = %q, error = %v", options.network, err)
	}
	if _, _, err := parseDNSUpdateOptions([]string{"--tcp=none"}); err == nil {
		t.Fatal("TCP flag accepted an invalid boolean")
	}
}

func TestParseDNSUpdateScriptSendsMultipleBatches(t *testing.T) {
	script := "zone example.test.\nupdate add one.example.test. 60 A 192.0.2.1\nsend\nupdate add two.example.test. 60 A 192.0.2.2\n"
	batches, err := parseDNSUpdateScript(strings.NewReader(script), "192.0.2.53", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || batches[0].server != "192.0.2.53:53" || batches[1].server != batches[0].server {
		t.Fatalf("parsed multiple batches = %#v", batches)
	}
	if batches[0].message.Ns[0].Header().Name != "one.example.test." || batches[1].message.Ns[0].Header().Name != "two.example.test." {
		t.Fatalf("batch operation names = %q, %q", batches[0].message.Ns[0].Header().Name, batches[1].message.Ns[0].Header().Name)
	}
}

func TestReadDNSUpdateSecretRequiresPrivateBase64File(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsig.secret")
	secret := base64.StdEncoding.EncodeToString([]byte("private tsig key"))
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readDNSUpdateSecret(path)
	if err != nil || got != secret {
		t.Fatalf("readDNSUpdateSecret() = %q, %v", got, err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := readDNSUpdateSecret(path); err == nil {
		t.Fatal("readDNSUpdateSecret accepted a group-readable secret file")
	}
}

func TestRunDNSUpdateSignsAndSendsWithoutHTTPConfiguration(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpListener, err := net.Listen("tcp", packetConn.LocalAddr().String())
	if err != nil {
		_ = packetConn.Close()
		t.Fatal(err)
	}
	const keyName = "cli-update.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("cli update integration secret"))
	requestReceived := make(chan bool, 2)
	acceptUpdates := func(header mdns.Header) mdns.MsgAcceptAction {
		if (int(header.Bits>>11) & 0xF) == mdns.OpcodeUpdate {
			return mdns.MsgAccept
		}
		return mdns.DefaultMsgAcceptFunc(header)
	}
	handler := mdns.HandlerFunc(func(writer mdns.ResponseWriter, request *mdns.Msg) {
		requestReceived <- request.IsTsig() != nil && writer.TsigStatus() == nil && request.Opcode == mdns.OpcodeUpdate
		response := new(mdns.Msg)
		response.SetReply(request)
		if signature := request.IsTsig(); signature != nil {
			response.SetTsig(signature.Hdr.Name, signature.Algorithm, 300, time.Now().Unix())
		}
		_ = writer.WriteMsg(response)
	})
	udpServer := &mdns.Server{
		PacketConn:    packetConn,
		TsigSecret:    map[string]string{keyName: secret},
		MsgAcceptFunc: acceptUpdates,
		Handler:       handler,
	}
	tcpServer := &mdns.Server{
		Listener:      tcpListener,
		TsigSecret:    map[string]string{keyName: secret},
		MsgAcceptFunc: acceptUpdates,
		Handler:       handler,
	}
	serveDone := make(chan error, 2)
	go func() { serveDone <- udpServer.ActivateAndServe() }()
	go func() { serveDone <- tcpServer.ActivateAndServe() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = udpServer.ShutdownContext(ctx)
		_ = tcpServer.ShutdownContext(ctx)
		_ = packetConn.Close()
		_ = tcpListener.Close()
	})

	secretPath := filepath.Join(t.TempDir(), "tsig.secret")
	if err := os.WriteFile(secretPath, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	address := packetConn.LocalAddr().String()
	script := "update add cli.example.test. 60 A 192.0.2.30\nsend\n"
	for _, networkFlag := range [][]string{nil, {"--tcp"}} {
		args := []string{"--server", address, "--zone", "example.test.", "--key-name", keyName, "--key-secret-file", secretPath}
		args = append(args, networkFlag...)
		var out, errOut bytes.Buffer
		code := Run(append([]string{"--lang", "ja", "dns", "update"}, args...), IO{In: strings.NewReader(script), Out: &out, Err: &errOut})
		if code != 0 {
			t.Fatalf("Run(dns update %v) = %d (stderr %q)", networkFlag, code, errOut.String())
		}
		select {
		case signed := <-requestReceived:
			if !signed {
				t.Fatal("DNS server received an unsigned or invalid UPDATE")
			}
		case err := <-serveDone:
			t.Fatalf("DNS test server stopped before receiving request: %v", err)
		case <-time.After(time.Second):
			t.Fatal("DNS server did not receive the update")
		}
		if !strings.Contains(out.String(), "DNS UPDATE が成功しました") || strings.Contains(out.String(), "DNS UPDATE succeeded") {
			t.Fatalf("DNS update output = %q", out.String())
		}
	}
}

func TestRunDNSUpdateSignsSIG0AndPreservesWireOverUDPAndTCP(t *testing.T) {
	key := &mdns.KEY{DNSKEY: mdns.DNSKEY{
		Hdr:      mdns.RR_Header{Name: "cli-sig0.example.test.", Rrtype: mdns.TypeKEY, Class: mdns.ClassINET},
		Protocol: 3, Algorithm: mdns.ED25519,
	}}
	private, err := key.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	verified := make(chan error, 2)
	authoritative := redns.NewAuthoritativeWithSource(nil)
	authoritative.SetSIG0UpdateHandler(func(_ context.Context, signerName, _ string, request *mdns.Msg, wire []byte) *mdns.Msg {
		verifyErr := error(nil)
		if signerName != key.Hdr.Name {
			verifyErr = errors.New("unexpected SIG(0) signer name")
		} else {
			verifyErr = redns.VerifySIG0RequestWire(request, key, time.Now().UTC(), wire)
		}
		verified <- verifyErr
		response := new(mdns.Msg)
		response.SetReply(request)
		if verifyErr != nil {
			response.Rcode = mdns.RcodeNotAuth
		}
		return response
	})
	packetConn, tcpListener, port := reserveClientDNSListeners(t)
	service, err := redns.StartDo53WithListeners(packetConn, tcpListener, authoritative.Handler())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	directory := t.TempDir()
	publicPath := filepath.Join(directory, "update.key")
	privatePath := filepath.Join(directory, "update.private")
	if err := os.WriteFile(publicPath, []byte(key.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privatePath, []byte(key.PrivateKeyString(private)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, networkFlag := range [][]string{nil, {"--tcp"}} {
		args := []string{
			"--server", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
			"--zone", "example.test.", "--sig0-public-key-file", publicPath,
			"--sig0-private-key-file", privatePath,
		}
		args = append(args, networkFlag...)
		var output, errorOutput bytes.Buffer
		code := Run(append([]string{"dns", "update"}, args...), IO{
			In:  strings.NewReader("update add cli.example.test. 60 A 192.0.2.31\nsend\n"),
			Out: &output, Err: &errorOutput,
		})
		if code != 0 {
			t.Fatalf("Run(SIG(0) dns update %v) = %d: %s", networkFlag, code, errorOutput.String())
		}
		select {
		case verifyErr := <-verified:
			if verifyErr != nil {
				t.Fatalf("server rejected CLI SIG(0) wire signature: %v", verifyErr)
			}
		case <-time.After(time.Second):
			t.Fatal("server did not receive the CLI SIG(0) update")
		}
	}
}

func TestReadDNSUpdateSIG0KeyRejectsMismatchedPrivateKey(t *testing.T) {
	publicKey := &mdns.KEY{DNSKEY: mdns.DNSKEY{
		Hdr:      mdns.RR_Header{Name: "cli-sig0.example.test.", Rrtype: mdns.TypeKEY, Class: mdns.ClassINET},
		Protocol: 3, Algorithm: mdns.ED25519,
	}}
	if _, err := publicKey.Generate(256); err != nil {
		t.Fatal(err)
	}
	privateKey := &mdns.KEY{DNSKEY: mdns.DNSKEY{
		Hdr:      mdns.RR_Header{Name: publicKey.Hdr.Name, Rrtype: mdns.TypeKEY, Class: mdns.ClassINET},
		Protocol: 3, Algorithm: mdns.ED25519,
	}}
	private, err := privateKey.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	publicPath := filepath.Join(directory, "update.key")
	privatePath := filepath.Join(directory, "update.private")
	if err := os.WriteFile(publicPath, []byte(publicKey.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privatePath, []byte(privateKey.PrivateKeyString(private)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readDNSUpdateSIG0Key(publicPath, privatePath); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("readDNSUpdateSIG0Key() error = %v, want mismatched-key error", err)
	}
}

func TestRunDNSUpdateHelpUsesSelectedLanguage(t *testing.T) {
	var output bytes.Buffer
	if code := runDNSUpdate([]string{"--help"}, IO{Out: &output, Err: &bytes.Buffer{}}, "ja"); code != 0 {
		t.Fatalf("runDNSUpdate(--help) = %d", code)
	}
	for _, key := range []string{"dns_update_help_usage", "dns_update_help_description", "dns_update_help_example_tsig", "dns_update_help_example_sig0"} {
		message := i18n.TranslateFormat("ja", "cli."+key, map[string]string{"program": BinaryName()})
		if !strings.Contains(output.String(), message) {
			t.Errorf("Japanese DNS UPDATE help is missing %q: %q", message, output.String())
		}
	}
}

func reserveClientDNSListeners(t *testing.T) (net.PacketConn, net.Listener, int) {
	t.Helper()
	for range 10 {
		packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := packetConn.LocalAddr().(*net.UDPAddr).Port
		tcpListener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			return packetConn, tcpListener, port
		}
		_ = packetConn.Close()
	}
	t.Fatal("unable to bind matching DNS UDP and TCP listeners")
	return nil, nil, 0
}
