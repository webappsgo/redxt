package dns

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/bodgit/gssapi"
	krbgss "github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/types"
	mdns "github.com/miekg/dns"
)

func TestGSSTSIGKerberosWireInterop(t *testing.T) {
	if os.Getenv("REDXT_GSS_TEST_KDC") != "1" {
		t.Skip("set REDXT_GSS_TEST_KDC=1 to run the Kerberos interoperability test")
	}
	configuration, err := os.ReadFile(os.Getenv("KRB5_CONFIG"))
	if err != nil {
		t.Fatalf("read Kerberos configuration: %v", err)
	}
	realm := os.Getenv("REDXT_GSS_TEST_REALM")
	username := os.Getenv("REDXT_GSS_TEST_USERNAME")
	password := os.Getenv("REDXT_GSS_TEST_PASSWORD")
	serviceName := os.Getenv("REDXT_GSS_TEST_SERVICE")
	if realm == "" || username == "" || password == "" || serviceName == "" || os.Getenv("KRB5_KTNAME") == "" {
		t.Fatal("Kerberos interoperability configuration is incomplete")
	}
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			port := reserveDo53Port(t)
			keyName := network + ".kerberos.example.test."
			servicePrincipal := types.NewPrincipalName(nametype.KRB_NT_SRV_HST, serviceName)
			gssService := NewGSSTSIGService(func() (GSSAcceptorContext, error) {
				return gssapi.NewAcceptor(gssapi.WithServicePrincipal(&servicePrincipal))
			})
			provider := NewDynamicTSIGProvider(nil)
			provider.SetGSSTSIGService(gssService)
			authoritative := testAuthoritative()
			var peerPrincipal string
			authoritative.SetTKEYHandler(gssService.HandleTKEY)
			authoritative.SetUpdateHandler(func(_ context.Context, gotKey, _ string, request *mdns.Msg) *mdns.Msg {
				if gotKey != keyName {
					t.Errorf("authenticated key = %q, want %q", gotKey, keyName)
				}
				peerPrincipal, _ = gssService.PeerName(gotKey)
				response := new(mdns.Msg)
				response.SetReply(request)
				return response
			})
			server, err := StartDo53("127.0.0.1", port, authoritative.Handler(), provider)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Shutdown() })

			initiator, err := gssapi.NewInitiator(
				gssapi.WithConfig[gssapi.Initiator](string(configuration)),
				gssapi.WithRealm[gssapi.Initiator](realm),
				gssapi.WithUsername[gssapi.Initiator](username),
				gssapi.WithPassword[gssapi.Initiator](password),
			)
			if err != nil {
				t.Fatalf("create Kerberos initiator: %v", err)
			}
			t.Cleanup(func() { _ = initiator.Close() })
			flags := krbgss.ContextFlagInteg | krbgss.ContextFlagMutual | krbgss.ContextFlagReplay | krbgss.ContextFlagSequence
			clientToken, _, err := initiator.Initiate(serviceName, flags, nil)
			if err != nil {
				t.Fatalf("initiate Kerberos context: %v", err)
			}
			request := new(mdns.Msg)
			request.SetQuestion(keyName, mdns.TypeTKEY)
			request.Question[0].Qclass = mdns.ClassANY
			request.Extra = append(request.Extra, &mdns.TKEY{
				Hdr:       mdns.RR_Header{Name: keyName, Rrtype: mdns.TypeTKEY, Class: mdns.ClassANY},
				Algorithm: gssTSIGAlgorithm,
				Mode:      3,
				Key:       hex.EncodeToString(clientToken),
				KeySize:   uint16(len(clientToken)),
			})
			clientProvider := initiatorTSIGProvider{context: initiator}
			client := &mdns.Client{Net: network, Timeout: 5 * time.Second}
			address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
			negotiation, _, err := client.Exchange(request, address)
			if negotiation == nil || (err != nil && negotiation.IsTsig() == nil) {
				t.Fatalf("Kerberos TKEY negotiation over %s: %v", network, err)
			}
			if negotiation.IsTsig() == nil || negotiation.IsTsig().Algorithm != gssTSIGAlgorithm {
				var tkeyError uint16
				for _, answer := range negotiation.Answer {
					if tkey, ok := answer.(*mdns.TKEY); ok {
						tkeyError = tkey.Error
						break
					}
				}
				t.Fatalf("Kerberos TKEY response over %s was not GSS-signed: rcode %d, TKEY error %d", network, negotiation.Rcode, tkeyError)
			}
			var serverToken []byte
			for _, answer := range negotiation.Answer {
				if tkey, ok := answer.(*mdns.TKEY); ok {
					serverToken, err = hex.DecodeString(tkey.Key)
					if err != nil {
						t.Fatalf("decode Kerberos acceptor token: %v", err)
					}
					break
				}
			}
			_, continuing, err := initiator.Initiate(serviceName, flags, serverToken)
			if err != nil || continuing || !initiator.Established() {
				t.Fatalf("complete mutual Kerberos context: continuing %t, error %v", continuing, err)
			}
			negotiationWire, err := negotiation.Pack()
			if err != nil {
				t.Fatalf("pack Kerberos TKEY response: %v", err)
			}
			if err := mdns.TsigVerifyWithProvider(negotiationWire, clientProvider, "", false); err != nil {
				t.Fatalf("verify Kerberos TKEY response MIC: %v", err)
			}

			update := new(mdns.Msg)
			update.SetUpdate("example.test.")
			update.Ns = []mdns.RR{mustUpdateRR(t, "host.example.test. 60 IN A 192.0.2.46")}
			update.SetTsig(keyName, gssTSIGAlgorithm, 300, time.Now().Unix())
			client.TsigProvider = clientProvider
			response, _, err := client.Exchange(update, address)
			if err != nil {
				t.Fatalf("Kerberos-authenticated UPDATE over %s: %v", network, err)
			}
			if response.Rcode != mdns.RcodeSuccess || response.IsTsig() == nil || peerPrincipal == "" {
				t.Fatalf("Kerberos UPDATE response over %s = rcode %d, signed %t, peer %q", network, response.Rcode, response.IsTsig() != nil, peerPrincipal)
			}
		})
	}
}

type initiatorTSIGProvider struct {
	context interface {
		MakeSignature([]byte) ([]byte, error)
		VerifySignature([]byte, []byte) error
	}
}

func (p initiatorTSIGProvider) Generate(message []byte, _ *mdns.TSIG) ([]byte, error) {
	if p.context == nil {
		return nil, errors.New("dns: Kerberos initiator context is unavailable")
	}
	return p.context.MakeSignature(message)
}

func (p initiatorTSIGProvider) Verify(message []byte, signature *mdns.TSIG) error {
	if p.context == nil || signature == nil {
		return errors.New("dns: Kerberos initiator context is unavailable")
	}
	mac, err := hex.DecodeString(signature.MAC)
	if err != nil || len(mac) == 0 {
		return mdns.ErrAuth
	}
	return p.context.VerifySignature(message, mac)
}
