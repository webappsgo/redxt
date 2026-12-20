package dns

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bodgit/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/types"
	mdns "github.com/miekg/dns"
)

type nsupdateGSSAcceptor struct {
	GSSAcceptorContext
	acceptErrors chan<- string
}

func (a nsupdateGSSAcceptor) Accept(token []byte) ([]byte, bool, error) {
	output, continuing, err := a.GSSAcceptorContext.Accept(token)
	if err != nil {
		a.acceptErrors <- err.Error()
	}
	return output, continuing, err
}

func TestNSUpdateTSIGInteroperability(t *testing.T) {
	nsupdate, err := exec.LookPath("nsupdate")
	if err != nil {
		t.Skip("nsupdate is not installed")
	}
	for _, transport := range []struct {
		name string
		tcp  bool
	}{{name: "udp"}, {name: "tcp", tcp: true}} {
		t.Run(transport.name, func(t *testing.T) {
			port := reserveDo53Port(t)
			secret := base64.StdEncoding.EncodeToString([]byte("nsupdate interoperability secret"))
			const keyName = "nsupdate.example.test."
			updates := make(chan *mdns.Msg, 1)
			authoritative := testAuthoritative()
			authoritative.SetUpdateHandler(func(_ context.Context, gotKey, _ string, request *mdns.Msg) *mdns.Msg {
				if gotKey != keyName {
					t.Errorf("authenticated key = %q, want %q", gotKey, keyName)
				}
				updates <- request
				response := new(mdns.Msg)
				response.SetReply(request)
				return response
			})
			provider := NewDynamicTSIGProvider(func(gotName string) (TSIGCredential, error) {
				if gotName != keyName {
					return TSIGCredential{}, fmt.Errorf("unexpected TSIG key name %q", gotName)
				}
				return TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
			})
			service, err := StartDo53("127.0.0.1", port, authoritative.Handler(), provider)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = service.Shutdown() })

			arguments := []string{}
			if transport.tcp {
				arguments = append(arguments, "-v")
			}
			arguments = append(arguments, "-y", "hmac-sha256:"+keyName+":"+secret)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, nsupdate, arguments...)
			command.Stdin = strings.NewReader(fmt.Sprintf(
				"server 127.0.0.1 %d\nzone example.test.\n"+
					"prereq yxdomain existing.example.test.\n"+
					"prereq nxdomain absent.example.test.\n"+
					"prereq yxrrset exists.example.test. TXT\n"+
					"prereq yxrrset host.example.test. A 192.0.2.22\n"+
					"prereq nxrrset missing.example.test. AAAA\n"+
					"update add host.example.test. 60 A 192.0.2.22\n"+
					"update delete host.example.test. A 192.0.2.22\n"+
					"update delete old.example.test. MX\n"+
					"update delete gone.example.test.\nsend\n",
				port,
			))
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("nsupdate over %s failed: %v: %s", transport.name, err, strings.TrimSpace(string(output)))
			}
			select {
			case request := <-updates:
				if request.Opcode != mdns.OpcodeUpdate || request.IsTsig() == nil || len(request.Answer) != 5 || len(request.Ns) != 4 {
					t.Fatalf("received message = opcode %d, TSIG %v, prerequisites %d, updates %d", request.Opcode, request.IsTsig() != nil, len(request.Answer), len(request.Ns))
				}
				parsed, rcode, parseErr := ParseUpdateRequest(request)
				if parseErr != nil || rcode != mdns.RcodeSuccess {
					t.Fatalf("ParseUpdateRequest() rcode = %d, error = %v", rcode, parseErr)
				}
				wantPrerequisites := []UpdatePrerequisiteKind{UpdateNameInUse, UpdateNameNotInUse, UpdateRRsetExists, UpdateRRsetEquals, UpdateRRsetNotExists}
				for index, want := range wantPrerequisites {
					if parsed.Prerequisites[index].Kind != want {
						t.Errorf("prerequisite %d kind = %d, want %d", index, parsed.Prerequisites[index].Kind, want)
					}
				}
				wantOperations := []UpdateOperationKind{UpdateAddRecord, UpdateDeleteRecord, UpdateDeleteRRset, UpdateDeleteName}
				for index, want := range wantOperations {
					if parsed.Operations[index].Kind != want {
						t.Errorf("operation %d kind = %d, want %d", index, parsed.Operations[index].Kind, want)
					}
				}
			case <-time.After(time.Second):
				t.Fatal("nsupdate completed without sending an authenticated UPDATE")
			}
		})
	}
}

func TestNSUpdateSIG0Interoperability(t *testing.T) {
	nsupdate, err := exec.LookPath("nsupdate")
	if err != nil {
		t.Skip("nsupdate is not installed")
	}
	keygen, err := exec.LookPath("dnssec-keygen")
	if err != nil {
		t.Skip("dnssec-keygen is not installed")
	}
	keyDir := t.TempDir()
	const signerName = "dhcp.example.test."
	keyOutput, err := exec.Command(keygen, "-a", "ED25519", "-T", "KEY", "-n", "USER", "-C", "-K", keyDir, signerName).CombinedOutput()
	if err != nil {
		t.Fatalf("dnssec-keygen failed: %v: %s", err, strings.TrimSpace(string(keyOutput)))
	}
	keyBase := filepath.Join(keyDir, strings.TrimSpace(string(keyOutput)))
	keyText, err := os.ReadFile(keyBase + ".key")
	if err != nil {
		t.Fatal(err)
	}
	keyRecord, err := mdns.NewRR(strings.TrimSpace(string(keyText)))
	if err != nil {
		t.Fatalf("parse generated KEY: %v", err)
	}
	key, ok := keyRecord.(*mdns.KEY)
	if !ok {
		t.Fatalf("generated record type = %T, want KEY", keyRecord)
	}
	for _, transport := range []struct {
		name string
		tcp  bool
	}{{name: "udp"}, {name: "tcp", tcp: true}} {
		t.Run(transport.name, func(t *testing.T) {
			port := reserveDo53Port(t)
			verification := make(chan error, 1)
			authoritative := testAuthoritative()
			authoritative.SetSIG0UpdateHandler(func(_ context.Context, gotSigner, _ string, request *mdns.Msg, wire []byte) *mdns.Msg {
				var verifyErr error
				if gotSigner != signerName {
					verifyErr = fmt.Errorf("signer name = %q, want %q", gotSigner, signerName)
				} else {
					verifyErr = VerifySIG0RequestWire(request, key, time.Now().UTC(), wire)
				}
				if verifyErr == nil {
					verifyErr = verifyNSUpdateRFC2136Forms(request)
				}
				verification <- verifyErr
				response := new(mdns.Msg)
				response.SetReply(request)
				if verifyErr != nil {
					response.Rcode = mdns.RcodeNotAuth
				}
				return response
			})
			service, err := StartDo53("127.0.0.1", port, authoritative.Handler())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = service.Shutdown() })
			arguments := []string{"-k", keyBase + ".private"}
			if transport.tcp {
				arguments = append(arguments, "-v")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, nsupdate, arguments...)
			command.Stdin = strings.NewReader(fmt.Sprintf(
				"server 127.0.0.1 %d\nzone example.test.\n"+
					"prereq yxdomain existing.example.test.\n"+
					"prereq nxdomain absent.example.test.\n"+
					"prereq yxrrset exists.example.test. TXT\n"+
					"prereq yxrrset host.example.test. A 192.0.2.22\n"+
					"prereq nxrrset missing.example.test. AAAA\n"+
					"update add host.example.test. 60 A 192.0.2.22\n"+
					"update delete host.example.test. A 192.0.2.22\n"+
					"update delete old.example.test. MX\n"+
					"update delete gone.example.test.\nsend\n",
				port,
			))
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("nsupdate SIG(0) over %s failed: %v: %s", transport.name, err, strings.TrimSpace(string(output)))
			}
			select {
			case err := <-verification:
				if err != nil {
					t.Fatalf("verify nsupdate SIG(0) request over %s: %v", transport.name, err)
				}
			case <-ctx.Done():
				t.Fatalf("no SIG(0) update received over %s: %v", transport.name, ctx.Err())
			}
		})
	}
}

func verifyNSUpdateRFC2136Forms(request *mdns.Msg) error {
	if request == nil || request.Opcode != mdns.OpcodeUpdate || request.IsTsig() != nil || len(request.Answer) != 5 || len(request.Ns) != 4 {
		return fmt.Errorf("received UPDATE has invalid opcode, authentication type, or section counts")
	}
	parsed, rcode, err := ParseUpdateRequest(request)
	if err != nil || rcode != mdns.RcodeSuccess {
		return fmt.Errorf("ParseUpdateRequest() rcode = %d, error = %v", rcode, err)
	}
	wantPrerequisites := []UpdatePrerequisiteKind{UpdateNameInUse, UpdateNameNotInUse, UpdateRRsetExists, UpdateRRsetEquals, UpdateRRsetNotExists}
	for index, want := range wantPrerequisites {
		if parsed.Prerequisites[index].Kind != want {
			return fmt.Errorf("prerequisite %d kind = %d, want %d", index, parsed.Prerequisites[index].Kind, want)
		}
	}
	wantOperations := []UpdateOperationKind{UpdateAddRecord, UpdateDeleteRecord, UpdateDeleteRRset, UpdateDeleteName}
	for index, want := range wantOperations {
		if parsed.Operations[index].Kind != want {
			return fmt.Errorf("operation %d kind = %d, want %d", index, parsed.Operations[index].Kind, want)
		}
	}
	return nil
}

func TestNSUpdateGSSTSIGInteroperability(t *testing.T) {
	if os.Getenv("REDXT_GSS_TEST_NSUPDATE") != "1" {
		t.Skip("set REDXT_GSS_TEST_NSUPDATE=1 to run BIND nsupdate GSS-TSIG interoperability")
	}
	nsupdate, err := exec.LookPath("nsupdate")
	if err != nil {
		t.Skip("nsupdate is not installed")
	}
	serviceName := os.Getenv("REDXT_GSS_TEST_SERVICE")
	serverName := os.Getenv("REDXT_GSS_TEST_SERVER")
	realm := os.Getenv("REDXT_GSS_TEST_REALM")
	username := os.Getenv("REDXT_GSS_TEST_USERNAME")
	for _, name := range []string{"KRB5_CONFIG", "KRB5_KTNAME", "KRB5CCNAME", "REDXT_GSS_TEST_REALM", "REDXT_GSS_TEST_USERNAME", "REDXT_GSS_TEST_SERVICE", "REDXT_GSS_TEST_SERVER"} {
		if os.Getenv(name) == "" {
			t.Fatalf("GSS-TSIG nsupdate configuration is missing %s", name)
		}
	}
	service, principalHost, found := strings.Cut(serviceName, "/")
	if !found || !strings.EqualFold(service, "DNS") || strings.TrimSpace(principalHost) == "" {
		t.Fatal("GSS-TSIG nsupdate service principal must use the DNS service class and include a host")
	}
	addresses, err := net.LookupIP(serverName)
	if err != nil || len(addresses) == 0 {
		t.Fatal("GSS-TSIG nsupdate server name must resolve to this test host")
	}
	for _, address := range addresses {
		if !address.IsLoopback() {
			t.Fatal("GSS-TSIG nsupdate server name must resolve only to loopback addresses")
		}
	}

	for _, transport := range []struct {
		name string
		tcp  bool
	}{{name: "udp"}, {name: "tcp", tcp: true}} {
		t.Run(transport.name, func(t *testing.T) {
			port := reserveDo53Port(t)
			servicePrincipal := types.NewPrincipalName(nametype.KRB_NT_SRV_HST, serviceName)
			acceptErrors := make(chan string, 1)
			gssService := NewGSSTSIGService(func() (GSSAcceptorContext, error) {
				acceptor, err := gssapi.NewAcceptor(gssapi.WithServicePrincipal(&servicePrincipal))
				if err != nil {
					return nil, err
				}
				return nsupdateGSSAcceptor{GSSAcceptorContext: acceptor, acceptErrors: acceptErrors}, nil
			})
			provider := NewDynamicTSIGProvider(nil)
			provider.SetGSSTSIGService(gssService)
			tkeyResult := make(chan string, 8)
			type authenticatedUpdate struct {
				principal string
				request   *mdns.Msg
			}
			updates := make(chan authenticatedUpdate, 1)
			authoritative := testAuthoritative()
			authoritative.SetTKEYHandler(func(request *mdns.Msg) *mdns.Msg {
				response := gssService.HandleTKEY(request)
				tkeyError := mdns.RcodeSuccess
				if len(response.Answer) > 0 {
					if record, ok := response.Answer[0].(*mdns.TKEY); ok {
						tkeyError = int(record.Error)
					}
				}
				tkeyResult <- fmt.Sprintf("rcode=%d tkey_error=%d", response.Rcode, tkeyError)
				return response
			})
			authoritative.SetUpdateHandler(func(_ context.Context, keyName, _ string, request *mdns.Msg) *mdns.Msg {
				principal, ok := gssService.PeerName(keyName)
				if !ok {
					t.Errorf("GSS-TSIG update key %q has no authenticated principal", keyName)
				}
				updates <- authenticatedUpdate{principal: principal, request: request.Copy()}
				response := new(mdns.Msg)
				response.SetReply(request)
				return response
			})
			server, err := StartDo53("::", port, authoritative.Handler(), provider)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = server.Shutdown() })

			arguments := []string{"-g"}
			if transport.tcp {
				arguments = append(arguments, "-v")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, nsupdate, arguments...)
			command.Stdin = strings.NewReader(fmt.Sprintf(
				"server %s %d\nzone example.com.\nupdate add host-%s.example.com. 60 A 192.0.2.23\nsend\n",
				serverName, port, transport.name,
			))
			output, err := command.CombinedOutput()
			if err != nil {
				diagnostic := strings.TrimSpace(string(output))
				if len(diagnostic) > 512 {
					diagnostic = diagnostic[:512]
				}
				select {
				case result := <-tkeyResult:
					diagnostic += "; server " + result
				default:
				}
				select {
				case acceptErr := <-acceptErrors:
					diagnostic += "; GSS acceptor: " + acceptErr
				default:
				}
				t.Fatalf("BIND nsupdate GSS-TSIG over %s failed: %v: %s", transport.name, err, diagnostic)
			}
			select {
			case received := <-updates:
				expectedPrincipal := username + "@" + realm
				if !strings.EqualFold(received.principal, expectedPrincipal) {
					t.Fatalf("authenticated Kerberos principal = %q, want %q", received.principal, expectedPrincipal)
				}
				if received.request.Opcode != mdns.OpcodeUpdate || received.request.IsTsig() == nil || len(received.request.Ns) != 1 {
					t.Fatalf("received GSS-TSIG message = opcode %d, signed %t, updates %d", received.request.Opcode, received.request.IsTsig() != nil, len(received.request.Ns))
				}
				record, ok := received.request.Ns[0].(*mdns.A)
				if !ok || record.Hdr.Name != "host-"+transport.name+".example.com." || record.A.String() != "192.0.2.23" {
					t.Fatalf("received GSS-TSIG update = %#v", received.request.Ns[0])
				}
			case <-time.After(time.Second):
				t.Fatal("BIND nsupdate completed without sending an authenticated GSS-TSIG UPDATE")
			}
		})
	}
}
