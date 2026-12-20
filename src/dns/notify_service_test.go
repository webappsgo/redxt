package dns

import (
	"context"
	"encoding/base64"
	"net"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDo53RoutesOnlyAuthenticatedNOTIFYToSecondaryHandler(t *testing.T) {
	port := reserveDo53Port(t)
	const keyName = "secondary-xfr.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("secondary notify test secret"))
	server := testAuthoritative()
	called := make(chan struct {
		key  string
		zone string
	}, 1)
	server.SetNotifyHandler(func(_ context.Context, key, zone string) (bool, error) {
		called <- struct {
			key  string
			zone string
		}{key: key, zone: zone}
		return true, nil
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
	client := &mdns.Client{Net: "udp", Timeout: time.Second, TsigSecret: map[string]string{keyName: secret}}
	request := new(mdns.Msg)
	request.SetQuestion("secondary.example.test.", mdns.TypeSOA)
	request.Opcode = mdns.OpcodeNotify
	request.SetTsig(keyName, mdns.HmacSHA256, 300, time.Now().Unix())
	response, _, err := client.Exchange(request, address)
	if err != nil {
		t.Fatal(err)
	}
	if response.Opcode != mdns.OpcodeNotify || response.Rcode != mdns.RcodeSuccess || response.IsTsig() == nil {
		t.Fatalf("signed NOTIFY response = opcode %d rcode %d TSIG %v", response.Opcode, response.Rcode, response.IsTsig())
	}
	select {
	case received := <-called:
		if received.key != keyName || received.zone != "secondary.example.test." {
			t.Fatalf("NOTIFY callback = %#v", received)
		}
	case <-time.After(time.Second):
		t.Fatal("authenticated NOTIFY did not reach its handler")
	}
	unsigned := new(mdns.Msg)
	unsigned.SetQuestion("secondary.example.test.", mdns.TypeSOA)
	unsigned.Opcode = mdns.OpcodeNotify
	response, _, err = (&mdns.Client{Net: "udp", Timeout: time.Second}).Exchange(unsigned, address)
	if err != nil {
		t.Fatal(err)
	}
	if response.Rcode != mdns.RcodeNotAuth {
		t.Fatalf("unsigned NOTIFY rcode = %d, want NOTAUTH", response.Rcode)
	}
	select {
	case received := <-called:
		t.Fatalf("unsigned NOTIFY reached handler: %#v", received)
	default:
	}
}
