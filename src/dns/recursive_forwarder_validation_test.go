package dns

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestRecursiveForwarderResponseUsesIterativeDNSSECValidation(t *testing.T) {
	root, rootSigner := dnssecValidationKey(t, ".")
	child, childSigner := dnssecValidationKey(t, "example.")
	childDS := child.ToDS(mdns.SHA256)
	now := time.Now().UTC().Truncate(time.Second)
	rootSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{root}, now.Add(-time.Minute), now.Add(time.Hour))
	dsSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{childDS}, now.Add(-time.Minute), now.Add(time.Hour))
	childKeySignature := dnssecValidationSignature(t, childSigner, child, []mdns.RR{child}, now.Add(-time.Minute), now.Add(time.Hour))
	childNS, _ := mdns.NewRR("example. 300 IN NS ns.example.")
	childNSSignature := dnssecValidationSignature(t, childSigner, child, []mdns.RR{childNS}, now.Add(-time.Minute), now.Add(time.Hour))
	answer, _ := mdns.NewRR("www.example. 300 IN A 198.41.4.12")
	answerSignature := dnssecValidationSignature(t, childSigner, child, []mdns.RR{answer}, now.Add(-time.Minute), now.Add(time.Hour))
	rootAddress := netip.MustParseAddr("198.41.0.4")
	childAddress := netip.MustParseAddr("192.33.4.12")
	rootHints := &RootHintsManager{servers: []RootServer{{Name: "a.root-servers.net.", Addresses: []netip.Addr{rootAddress}}}}
	resolver := newIterativeResolver(rootHints, func(_ context.Context, request *mdns.Msg, server netip.Addr) (*mdns.Msg, error) {
		question := request.Question[0]
		response := new(mdns.Msg)
		response.SetReply(request)
		switch {
		case server == rootAddress && question.Name == "." && question.Qtype == mdns.TypeDNSKEY:
			response.Authoritative = true
			response.Answer = []mdns.RR{root, rootSignature}
		case server == rootAddress && question.Name == "example." &&
			(question.Qtype == mdns.TypeNS || question.Qtype == mdns.TypeDNSKEY):
			response.Ns = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300}, Ns: "ns.example."}}
			response.Extra = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "ns.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300}, A: []byte{192, 33, 4, 12}}}
		case server == rootAddress && question.Name == "example." && question.Qtype == mdns.TypeDS:
			response.Authoritative = true
			response.Answer = []mdns.RR{childDS, dsSignature}
		case server == childAddress && question.Name == "example." && question.Qtype == mdns.TypeDNSKEY:
			response.Authoritative = true
			response.Answer = []mdns.RR{child, childKeySignature}
		case server == childAddress && question.Name == "example." && question.Qtype == mdns.TypeNS:
			response.Authoritative = true
			response.Answer = []mdns.RR{childNS, childNSSignature}
		default:
			return nil, fmt.Errorf("unexpected iterative query %s %s to %s", question.Name, mdns.TypeToString[question.Qtype], server)
		}
		return response, nil
	}, []*mdns.DS{root.ToDS(mdns.SHA256)})
	resolver.forwarders = []UpstreamForwarder{{Endpoint: "udp://1.1.1.1:53", Transport: "udp"}}
	resolver.forwarderExchange = func(_ context.Context, request *mdns.Msg, _ UpstreamForwarder) (*mdns.Msg, error) {
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{answer, answerSignature}
		return response, nil
	}
	validationState := &recursiveResolutionState{now: now, visiting: make(map[string]bool), trustedKeys: make(map[string][]*mdns.DNSKEY)}
	if _, secure, err := resolver.resolveMinimizedPlan(context.Background(), mdns.Question{Name: "example.", Qtype: mdns.TypeDNSKEY, Qclass: mdns.ClassINET}, validationState, 0); err != nil || !secure {
		t.Fatalf("iterative signer-key validation = %t, error %v", secure, err)
	}
	forwarded := new(mdns.Msg)
	forwarded.SetQuestion("www.example.", mdns.TypeA)
	forwarded.Answer = []mdns.RR{answer, answerSignature}
	if err := ValidateSecureDNSResponse(forwarded.Question[0], forwarded, validationState.trustedKeys, now); err != nil {
		t.Fatalf("forwarded answer validation error = %v", err)
	}
	request := new(mdns.Msg)
	request.SetQuestion("www.example.", mdns.TypeA)
	request.SetEdns0(1232, true)

	response, err := resolver.ResolveMsg(context.Background(), request)
	if err != nil {
		t.Fatalf("ResolveMsg() error = %v", err)
	}
	if !response.AuthenticatedData || len(response.Answer) != 2 || response.Answer[0].Header().Rrtype != mdns.TypeA {
		t.Fatalf("forwarded secure response AD/answer = %t/%v", response.AuthenticatedData, response.Answer)
	}
}
