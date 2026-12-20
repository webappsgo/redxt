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

func TestForwardTSIGUpdateUsesAuthenticatedMasterAndPreservesResponseCode(t *testing.T) {
	const keyName = "update.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("shared update forwarding secret"))
	port := reserveDo53Port(t)
	server := testAuthoritative()
	called := make(chan struct{}, 1)
	server.SetUpdateHandler(func(_ context.Context, gotKey, _ string, request *mdns.Msg) *mdns.Msg {
		if gotKey != keyName {
			t.Errorf("master received key %q, want %q", gotKey, keyName)
		}
		called <- struct{}{}
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Rcode = mdns.RcodeRefused
		return response
	})
	provider := NewDynamicTSIGProvider(func(gotName string) (TSIGCredential, error) {
		if gotName != keyName {
			t.Errorf("master credential lookup = %q, want %q", gotName, keyName)
		}
		return TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	service, err := StartDo53("127.0.0.1", port, server.Handler(), provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	request := new(mdns.Msg)
	request.SetUpdate("example.test.")
	request.Ns = []mdns.RR{mustUpdateRR(t, "host.example.test. 60 IN A 192.0.2.20")}
	response, err := ForwardTSIGUpdate(context.Background(), []string{"bad-master", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}, request, keyName, mdns.HmacSHA256, secret)
	if err != nil {
		t.Fatalf("ForwardTSIGUpdate: %v", err)
	}
	if response.Rcode != mdns.RcodeRefused || response.IsTsig() == nil {
		t.Fatalf("master response = rcode %d TSIG %#v", response.Rcode, response.IsTsig())
	}
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("configured master did not receive forwarded UPDATE")
	}
}
