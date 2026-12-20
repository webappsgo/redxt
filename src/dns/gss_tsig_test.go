package dns

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

type testGSSAcceptor struct {
	peer        string
	expires     time.Time
	steps       int
	maxSteps    int
	established bool
	noOutput    bool
}

func (a *testGSSAcceptor) Accept([]byte) ([]byte, bool, error) {
	a.steps++
	if a.steps < a.maxSteps {
		return []byte("continue"), true, nil
	}
	a.established = true
	if a.noOutput {
		return nil, false, nil
	}
	return []byte("server-token"), false, nil
}

func (a *testGSSAcceptor) Established() bool { return a.established }
func (a *testGSSAcceptor) Expiry() time.Time { return a.expires }
func (a *testGSSAcceptor) PeerName() string  { return a.peer }
func (a *testGSSAcceptor) MakeSignature(message []byte) ([]byte, error) {
	return append([]byte("mic:"), message...), nil
}
func (a *testGSSAcceptor) VerifySignature(message, signature []byte) error {
	want, _ := a.MakeSignature(message)
	if string(signature) != string(want) {
		return errors.New("invalid test MIC")
	}
	return nil
}
func (*testGSSAcceptor) Close() error { return nil }

func TestGSSTSIGTKEYNegotiationAndMIC(t *testing.T) {
	acceptor := &testGSSAcceptor{peer: "host/dns01.example.test@EXAMPLE.TEST", expires: time.Now().Add(time.Hour), maxSteps: 2}
	service := NewGSSTSIGService(func() (GSSAcceptorContext, error) { return acceptor, nil })
	first := service.HandleTKEY(testTKEYRequest("context.example.test.", 3, "client-token"))
	if len(first.Answer) != 1 || first.IsTsig() != nil {
		t.Fatalf("continuation response = %+v", first)
	}
	second := service.HandleTKEY(testTKEYRequest("context.example.test.", 3, "client-final"))
	if len(second.Answer) != 1 || second.IsTsig() == nil || second.IsTsig().Algorithm != gssTSIGAlgorithm {
		t.Fatalf("final response did not establish and sign the context: %+v", second)
	}
	if principal, ok := service.PeerName("context.example.test."); !ok || principal != acceptor.peer {
		t.Fatalf("PeerName() = %q, %t", principal, ok)
	}
	message := []byte("canonical DNS TSIG input")
	mac, err := service.Generate(message, second.IsTsig())
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	second.IsTsig().MAC = hex.EncodeToString(mac)
	if err := service.Verify(message, second.IsTsig()); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	second.IsTsig().MAC = hex.EncodeToString([]byte("wrong"))
	if err := service.Verify(message, second.IsTsig()); err == nil {
		t.Fatal("Verify() accepted an invalid GSS MIC")
	}
}

func TestGSSTSIGTKEYCompleteWithoutOutputTokenEchoesClientRecord(t *testing.T) {
	acceptor := &testGSSAcceptor{
		peer: "host/dns01.example.test@EXAMPLE.TEST", expires: time.Now().Add(time.Hour), maxSteps: 1, noOutput: true,
	}
	service := NewGSSTSIGService(func() (GSSAcceptorContext, error) { return acceptor, nil })
	request := testTKEYRequest("context-no-output.example.test.", 3, "client-token")
	clientTKEY := request.Extra[0].(*mdns.TKEY)
	clientTKEY.Inception = 100
	clientTKEY.Expiration = 200
	clientTKEY.OtherData = "0102"
	clientTKEY.OtherLen = 2
	response := service.HandleTKEY(request)
	if len(response.Answer) != 1 {
		t.Fatalf("TKEY response answer count = %d, want 1", len(response.Answer))
	}
	answer, ok := response.Answer[0].(*mdns.TKEY)
	if !ok || !reflect.DeepEqual(answer, clientTKEY) {
		t.Fatalf("TKEY answer = %#v, want exact client record %#v", response.Answer[0], clientTKEY)
	}
	if response.IsTsig() == nil || response.IsTsig().Algorithm != gssTSIGAlgorithm {
		t.Fatalf("completed TKEY response is not signed: %+v", response)
	}
	if _, err := service.Generate([]byte("signed TKEY response"), response.IsTsig()); err != nil {
		t.Fatalf("generate response MIC: %v", err)
	}
}

func TestGSSTSIGTKEYRejectsUnsupportedAndRepeatedNegotiation(t *testing.T) {
	service := NewGSSTSIGService(func() (GSSAcceptorContext, error) {
		return &testGSSAcceptor{peer: "host/dns01@EXAMPLE.TEST", expires: time.Now().Add(time.Hour), maxSteps: maxGSSRounds + 1}, nil
	})
	unsupported := testTKEYRequest("badmode.example.test.", 1, "")
	if got := service.HandleTKEY(unsupported).Answer[0].(*mdns.TKEY).Error; got != mdns.RcodeBadMode {
		t.Fatalf("unsupported mode error = %d, want %d", got, mdns.RcodeBadMode)
	}
	wrongAlgorithm := testTKEYRequest("badalg.example.test.", 3, "")
	wrongAlgorithm.Extra[0].(*mdns.TKEY).Algorithm = "hmac-sha256."
	if got := service.HandleTKEY(wrongAlgorithm).Answer[0].(*mdns.TKEY).Error; got != mdns.RcodeBadAlg {
		t.Fatalf("unsupported algorithm error = %d, want %d", got, mdns.RcodeBadAlg)
	}
	var response *mdns.Msg
	for range maxGSSRounds + 1 {
		response = service.HandleTKEY(testTKEYRequest("rounds.example.test.", 3, "client-token"))
	}
	if len(response.Answer) != 1 || response.Answer[0].(*mdns.TKEY).Error != mdns.RcodeBadKey {
		t.Fatalf("excessive negotiation response = %+v", response)
	}
	if _, ok := service.PeerName("rounds.example.test."); ok {
		t.Fatal("context remained available after excessive negotiation rounds")
	}
}

func TestGSSTSIGTKEYDeletionRemovesContextAfterSignedResponse(t *testing.T) {
	acceptor := &testGSSAcceptor{peer: "host/dns01@EXAMPLE.TEST", expires: time.Now().Add(time.Hour), maxSteps: 1}
	service := NewGSSTSIGService(func() (GSSAcceptorContext, error) { return acceptor, nil })
	keyName := "delete.example.test."
	negotiated := service.HandleTKEY(testTKEYRequest(keyName, 3, "client-token"))
	if negotiated.IsTsig() == nil {
		t.Fatal("negotiation response did not request GSS signing")
	}
	deletion := testTKEYRequest(keyName, 5, "")
	deletion.Extra = append(deletion.Extra, &mdns.TSIG{
		Hdr:       mdns.RR_Header{Name: keyName, Rrtype: mdns.TypeTSIG, Class: mdns.ClassANY},
		Algorithm: gssTSIGAlgorithm,
	})
	response := service.HandleTKEY(deletion)
	if response.IsTsig() == nil || response.Answer[0].(*mdns.TKEY).Mode != 5 {
		t.Fatalf("key deletion response = %+v", response)
	}
	if _, err := service.Generate([]byte("signed deletion"), response.IsTsig()); err != nil {
		t.Fatalf("sign deletion response: %v", err)
	}
	if _, ok := service.PeerName(keyName); ok {
		t.Fatal("context survived its signed deletion response")
	}
}

func TestGSSTSIGNegotiationAndUpdateOverUDPAndTCP(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			port := reserveDo53Port(t)
			keyName := network + ".gss.example.test."
			acceptor := &testGSSAcceptor{
				peer: "host/dns01.example.test@EXAMPLE.TEST", expires: time.Now().Add(time.Hour), maxSteps: 1,
			}
			gss := NewGSSTSIGService(func() (GSSAcceptorContext, error) { return acceptor, nil })
			provider := NewDynamicTSIGProvider(nil)
			provider.SetGSSTSIGService(gss)
			authoritative := testAuthoritative()
			authoritative.SetTKEYHandler(gss.HandleTKEY)
			authoritative.SetUpdateHandler(func(_ context.Context, gotKey, _ string, request *mdns.Msg) *mdns.Msg {
				if gotKey != keyName {
					t.Errorf("authenticated key = %q, want %q", gotKey, keyName)
				}
				response := new(mdns.Msg)
				response.SetReply(request)
				return response
			})
			server, err := StartDo53("127.0.0.1", port, authoritative.Handler(), provider)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Shutdown() })
			address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			client := &mdns.Client{Net: network, Timeout: time.Second, TsigProvider: provider}
			negotiation, _, err := client.Exchange(testTKEYRequest(keyName, 3, "client-token"), address)
			if err != nil {
				t.Fatalf("TKEY negotiation over %s: %v", network, err)
			}
			if negotiation.IsTsig() == nil || negotiation.IsTsig().Algorithm != gssTSIGAlgorithm {
				t.Fatalf("TKEY negotiation response over %s was not signed: %+v", network, negotiation)
			}
			update := new(mdns.Msg)
			update.SetUpdate("example.test.")
			update.Ns = []mdns.RR{mustUpdateRR(t, "host.example.test. 60 IN A 192.0.2.45")}
			update.SetTsig(keyName, gssTSIGAlgorithm, 300, time.Now().Unix())
			response, _, err := client.Exchange(update, address)
			if err != nil {
				t.Fatalf("authenticated UPDATE over %s: %v", network, err)
			}
			if response.Rcode != mdns.RcodeSuccess || response.IsTsig() == nil {
				t.Fatalf("UPDATE response over %s = rcode %d TSIG %v", network, response.Rcode, response.IsTsig())
			}
		})
	}
}

func testTKEYRequest(keyName string, mode uint16, token string) *mdns.Msg {
	message := new(mdns.Msg)
	message.SetQuestion(keyName, mdns.TypeTKEY)
	message.Question[0].Qclass = mdns.ClassANY
	message.Extra = append(message.Extra, &mdns.TKEY{
		Hdr:       mdns.RR_Header{Name: keyName, Rrtype: mdns.TypeTKEY, Class: mdns.ClassANY},
		Algorithm: gssTSIGAlgorithm,
		Mode:      mode,
		Key:       hex.EncodeToString([]byte(token)),
		KeySize:   uint16(len(token)),
	})
	return message
}

func TestCanonicalGSSAlgorithm(t *testing.T) {
	if got := canonicalTSIGAlgorithm(strings.ToUpper(gssTSIGAlgorithm)); got != gssTSIGAlgorithm {
		t.Fatalf("canonical GSS-TSIG algorithm = %q", got)
	}
}
