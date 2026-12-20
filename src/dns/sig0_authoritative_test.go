package dns

import (
	"context"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestAuthoritativeDispatchesSIG0SignerAndRejectsConflictingSignature(t *testing.T) {
	server := testAuthoritative()
	const signer = "client.example.test."
	var handled int
	server.SetUpdateHandler(func(_ context.Context, keyName, _ string, request *mdns.Msg) *mdns.Msg {
		handled++
		if keyName != signer {
			t.Errorf("SIG(0) signer = %q, want %q", keyName, signer)
		}
		response := new(mdns.Msg)
		response.SetReply(request)
		return response
	})
	request := new(mdns.Msg)
	request.SetUpdate("example.com.")
	request.Extra = []mdns.RR{&mdns.SIG{RRSIG: mdns.RRSIG{
		Hdr:         mdns.RR_Header{Name: ".", Rrtype: mdns.TypeSIG, Class: mdns.ClassANY},
		TypeCovered: 0, SignerName: signer,
	}}}
	writer := &captureDNSResponseWriter{network: "udp"}
	server.ServeDNS(writer, request)
	if writer.response == nil || writer.response.Rcode != mdns.RcodeSuccess || handled != 1 {
		t.Fatalf("SIG(0) request dispatch = response %#v, handled %d", writer.response, handled)
	}

	conflict := request.Copy()
	conflict.SetTsig("shared.example.test.", mdns.HmacSHA256, 300, 1)
	writer = &captureDNSResponseWriter{network: "udp"}
	server.ServeDNS(writer, conflict)
	if writer.response == nil || writer.response.Rcode != mdns.RcodeNotAuth || handled != 1 {
		t.Fatalf("conflicting SIG(0)+TSIG dispatch = response %#v, handled %d", writer.response, handled)
	}
}
