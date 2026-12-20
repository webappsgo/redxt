package dns

import (
	"context"
	"encoding/base64"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDo53RoutesOnlyAuthenticatedUpdatesToUpdateHandler(t *testing.T) {
	port := reserveDo53Port(t)
	secretBytes := []byte("server-scoped update secret")
	secret := base64.StdEncoding.EncodeToString(secretBytes)
	const keyName = "update.example.test."
	var handled atomic.Int32
	var peerIPSeen atomic.Bool
	authFailures := make(chan struct {
		zone   string
		reason string
		ip     string
	}, 2)
	server := testAuthoritative()
	server.SetUpdateAuthFailureHandler(func(remoteIP, zoneName, reason string) {
		authFailures <- struct {
			zone   string
			reason string
			ip     string
		}{zone: zoneName, reason: reason, ip: remoteIP}
	})
	server.SetUpdateHandler(func(_ context.Context, verifiedKey, peerIP string, request *mdns.Msg) *mdns.Msg {
		if verifiedKey != keyName {
			t.Errorf("verified key name = %q, want %q", verifiedKey, keyName)
		}
		if parsed, err := netip.ParseAddr(peerIP); err == nil && parsed.IsLoopback() {
			peerIPSeen.Store(true)
		}
		if _, rcode, err := ParseUpdateRequest(request); err != nil || rcode != mdns.RcodeSuccess {
			t.Errorf("update parser returned rcode %d, error %v", rcode, err)
		}
		handled.Add(1)
		response := new(mdns.Msg)
		response.SetReply(request)
		return response
	})
	provider := NewDynamicTSIGProvider(func(gotName string) (TSIGCredential, error) {
		if gotName != keyName {
			t.Errorf("TSIG lookup name = %q, want %q", gotName, keyName)
		}
		return TSIGCredential{Algorithm: "hmac-sha256", Secret: secret}, nil
	})
	service, err := StartDo53("127.0.0.1", port, server.Handler(), provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			request := new(mdns.Msg)
			request.SetUpdate("example.test.")
			request.Answer = []mdns.RR{mustUpdateRR(t, "host.example.test. 0 IN A 192.0.2.10")}
			request.Ns = []mdns.RR{mustUpdateRR(t, "host.example.test. 60 IN A 192.0.2.10")}
			request.SetEdns0(1232, false)
			request.AuthenticatedData = true
			request.SetTsig(keyName, mdns.HmacSHA256, 300, time.Now().Unix())
			client := &mdns.Client{Net: network, Timeout: time.Second, TsigSecret: map[string]string{keyName: secret}}
			response, _, err := client.Exchange(request, address)
			if err != nil {
				t.Fatal(err)
			}
			if response.Rcode != mdns.RcodeSuccess || response.IsTsig() == nil || response.AuthenticatedData {
				t.Fatalf("signed update response = rcode %d TSIG %v", response.Rcode, response.IsTsig())
			}
			if len(response.Question) != 0 || len(response.Answer) != 0 || len(response.Ns) != 0 || len(response.Extra) != 2 || response.IsEdns0() == nil {
				t.Fatalf("signed UPDATE response copied request sections: zone=%d prerequisites=%d updates=%d additional=%d", len(response.Question), len(response.Answer), len(response.Ns), len(response.Extra))
			}
		})
	}

	unsigned := new(mdns.Msg)
	unsigned.SetUpdate("example.test.")
	client := &mdns.Client{Net: "udp", Timeout: time.Second}
	response, _, err := client.Exchange(unsigned, address)
	if err != nil {
		t.Fatal(err)
	}
	if response.Rcode != mdns.RcodeNotAuth {
		t.Fatalf("unsigned update rcode = %d, want NOTAUTH", response.Rcode)
	}
	badSignature := new(mdns.Msg)
	badSignature.SetUpdate("example.test.")
	badSignature.SetTsig(keyName, mdns.HmacSHA256, 300, time.Now().Unix())
	badClient := &mdns.Client{Net: "udp", Timeout: time.Second, TsigSecret: map[string]string{keyName: base64.StdEncoding.EncodeToString([]byte("incorrect secret"))}}
	response, _, err = badClient.Exchange(badSignature, address)
	if err != nil {
		t.Fatal(err)
	}
	if response.Rcode != mdns.RcodeNotAuth {
		t.Fatalf("invalid-signature update rcode = %d, want NOTAUTH", response.Rcode)
	}
	for _, want := range []string{"missing_tsig", "invalid_tsig"} {
		select {
		case failure := <-authFailures:
			if failure.reason != want || failure.zone != "example.test." {
				t.Errorf("auth failure = %+v, want reason %q and canonical zone", failure, want)
			}
			if ip, err := netip.ParseAddr(failure.ip); err != nil || !ip.IsLoopback() {
				t.Errorf("auth failure peer IP = %q, want loopback address", failure.ip)
			}
		default:
			t.Fatalf("no audit callback for %s UPDATE", want)
		}
	}
	if got := handled.Load(); got != 2 {
		t.Fatalf("update handler calls = %d, want 2 authenticated requests", got)
	}
	if !peerIPSeen.Load() {
		t.Fatal("authenticated UPDATE handler did not receive the network peer IP")
	}
}

func TestDo53RateLimitsUpdatesByClientAndZone(t *testing.T) {
	port := reserveDo53Port(t)
	server := testAuthoritative()
	var calls []string
	server.SetUpdateRateLimiter(func(clientIP, zone string) bool {
		key := clientIP + "|" + zone
		calls = append(calls, key)
		return len(calls) != 2
	})
	service, err := StartDo53("127.0.0.1", port, server.Handler(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	client := &mdns.Client{Net: "udp", Timeout: time.Second}
	update := func(zone string) int {
		request := new(mdns.Msg)
		request.SetUpdate(zone)
		response, _, exchangeErr := client.Exchange(request, address)
		if exchangeErr != nil {
			t.Fatal(exchangeErr)
		}
		return response.Rcode
	}
	if got := update("example.test."); got != mdns.RcodeNotAuth {
		t.Fatalf("first UPDATE rcode = %d, want NOTAUTH", got)
	}
	if got := update("example.test."); got != mdns.RcodeRefused {
		t.Fatalf("limited UPDATE rcode = %d, want REFUSED", got)
	}
	if got := update("other.test."); got != mdns.RcodeNotAuth {
		t.Fatalf("different-zone UPDATE rcode = %d, want NOTAUTH", got)
	}
	if len(calls) != 3 || calls[0] != calls[1] || calls[2] == calls[0] {
		t.Fatalf("rate-limit keys = %v, want same client-zone key for repeat and distinct key for other zone", calls)
	}
}

func reserveDo53Port(t *testing.T) int {
	t.Helper()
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
			return candidate
		}
	}
	t.Fatal("could not reserve a local UDP/TCP port")
	return 0
}

func mustUpdateRR(t *testing.T, value string) mdns.RR {
	t.Helper()
	record, err := mdns.NewRR(value)
	if err != nil {
		t.Fatal(err)
	}
	return record
}
