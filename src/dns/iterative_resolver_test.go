package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestIterativeResolverMinimizesAndValidatesSecureDelegation(t *testing.T) {
	root, rootSigner := dnssecValidationKey(t, ".")
	child, childSigner := dnssecValidationKey(t, "example.")
	childDS := child.ToDS(mdns.SHA256)
	now := time.Now().UTC().Truncate(time.Second)
	rootSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{root}, now.Add(-time.Minute), now.Add(time.Hour))
	dsSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{childDS}, now.Add(-time.Minute), now.Add(time.Hour))
	childKeySignature := dnssecValidationSignature(t, childSigner, child, []mdns.RR{child}, now.Add(-time.Minute), now.Add(time.Hour))
	childNS, err := mdns.NewRR("example. 300 IN NS ns.example.")
	if err != nil {
		t.Fatal(err)
	}
	childNSSignature := dnssecValidationSignature(t, childSigner, child, []mdns.RR{childNS}, now.Add(-time.Minute), now.Add(time.Hour))
	answer, err := mdns.NewRR("www.example. 300 IN A 198.41.4.12")
	if err != nil {
		t.Fatal(err)
	}
	answerSignature := dnssecValidationSignature(t, childSigner, child, []mdns.RR{answer}, now.Add(-time.Minute), now.Add(time.Hour))
	rootAddress := netip.MustParseAddr("198.41.0.4")
	childAddress := netip.MustParseAddr("192.33.4.12")
	roots := &RootHintsManager{servers: []RootServer{{Name: "a.root-servers.net.", Addresses: []netip.Addr{rootAddress}}}}
	var queried []mdns.Question
	badRRSIG := false
	resolver := newIterativeResolver(roots, func(_ context.Context, request *mdns.Msg, server netip.Addr) (*mdns.Msg, error) {
		question := request.Question[0]
		queried = append(queried, question)
		switch {
		case server == rootAddress && question.Name == "." && question.Qtype == mdns.TypeDNSKEY:
			response := new(mdns.Msg)
			response.SetReply(request)
			response.Authoritative = true
			response.Answer = []mdns.RR{root, rootSignature}
			return response, nil
		case server == rootAddress && question.Name == "example." && question.Qtype == mdns.TypeNS:
			response := new(mdns.Msg)
			response.SetReply(request)
			response.Ns = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300}, Ns: "ns.example."}}
			response.Extra = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "ns.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300}, A: []byte{192, 33, 4, 12}}}
			return response, nil
		case server == rootAddress && question.Name == "example." && question.Qtype == mdns.TypeDS:
			response := new(mdns.Msg)
			response.SetReply(request)
			response.Authoritative = true
			response.Answer = []mdns.RR{childDS, dsSignature}
			return response, nil
		case server == childAddress && question.Name == "example." && question.Qtype == mdns.TypeDNSKEY:
			response := new(mdns.Msg)
			response.SetReply(request)
			response.Authoritative = true
			response.Answer = []mdns.RR{child, childKeySignature}
			return response, nil
		case server == childAddress && question.Name == "example." && question.Qtype == mdns.TypeNS:
			response := new(mdns.Msg)
			response.SetReply(request)
			response.Authoritative = true
			response.Answer = []mdns.RR{childNS, childNSSignature}
			return response, nil
		case server == rootAddress && question.Name == "www.example." && question.Qtype == mdns.TypeA:
			response := new(mdns.Msg)
			response.SetReply(request)
			response.Ns = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300}, Ns: "ns.example."}}
			response.Extra = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "ns.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300}, A: []byte{192, 33, 4, 12}}}
			return response, nil
		case server == rootAddress && question.Name == "www.example." && question.Qtype == mdns.TypeRRSIG:
			response := new(mdns.Msg)
			response.SetReply(request)
			response.Ns = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300}, Ns: "ns.example."}}
			response.Extra = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "ns.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300}, A: []byte{192, 33, 4, 12}}}
			return response, nil
		case server == childAddress && question.Name == "www.example." && question.Qtype == mdns.TypeA:
			response := new(mdns.Msg)
			response.SetReply(request)
			response.Authoritative = true
			response.Answer = []mdns.RR{answer, answerSignature}
			return response, nil
		case server == childAddress && question.Name == "www.example." && question.Qtype == mdns.TypeRRSIG:
			response := new(mdns.Msg)
			response.SetReply(request)
			response.Authoritative = true
			signature := mdns.Copy(answerSignature)
			if badRRSIG {
				signature.(*mdns.RRSIG).Signature = "AA=="
			}
			response.Answer = []mdns.RR{signature}
			return response, nil
		default:
			return nil, fmt.Errorf("unexpected query %s %s to %s", question.Name, mdns.TypeToString[question.Qtype], server)
		}
	}, []*mdns.DS{root.ToDS(mdns.SHA256)})
	request := new(mdns.Msg)
	request.SetQuestion("www.example.", mdns.TypeA)
	request.Id = 998
	request.RecursionDesired = true

	response, err := resolver.ResolveMsg(context.Background(), request)
	if err != nil {
		t.Fatalf("ResolveMsg() error = %v", err)
	}
	if response.Id != request.Id || !response.RecursionAvailable || response.Authoritative || !response.AuthenticatedData {
		t.Fatalf("recursive response flags/id = %d, RA:%t AA:%t AD:%t", response.Id, response.RecursionAvailable, response.Authoritative, response.AuthenticatedData)
	}
	if len(response.Answer) != 1 || response.Answer[0].Header().Rrtype != mdns.TypeA {
		t.Fatalf("non-DO answer section = %v, want only the A record", response.Answer)
	}
	if len(queried) < 8 || queried[1].Name != "example." || queried[1].Qtype != mdns.TypeNS {
		t.Fatalf("query plan did not begin with minimized example NS: %v", queried)
	}

	dnssecRequest := request.Copy()
	dnssecRequest.SetEdns0(1232, true)
	dnssecResponse, err := resolver.ResolveMsg(context.Background(), dnssecRequest)
	if err != nil {
		t.Fatalf("DO ResolveMsg() error = %v", err)
	}
	if !hasType(dnssecResponse.Answer, mdns.TypeRRSIG) {
		t.Fatalf("DO response omitted signatures: %v", dnssecResponse.Answer)
	}
	rrsigRequest := request.Copy()
	rrsigRequest.Question[0].Qtype = mdns.TypeRRSIG
	rrsigRequest.SetEdns0(1232, true)
	rrsigResponse, err := resolver.ResolveMsg(context.Background(), rrsigRequest)
	if err != nil {
		t.Fatalf("RRSIG ResolveMsg() error = %v", err)
	}
	if !rrsigResponse.AuthenticatedData || len(rrsigResponse.Answer) != 1 ||
		rrsigResponse.Answer[0].Header().Rrtype != mdns.TypeRRSIG {
		t.Fatalf("RRSIG response = AD:%t Answer:%v", rrsigResponse.AuthenticatedData, rrsigResponse.Answer)
	}
	badRRSIG = true
	if _, err := resolver.ResolveMsg(context.Background(), rrsigRequest); !errors.Is(err, ErrDNSSECBogus) {
		t.Fatalf("tampered RRSIG query error = %v, want DNSSEC bogus", err)
	}
}

func TestIterativeResolverFailsClosedOnBogusAnswer(t *testing.T) {
	root, rootSigner := dnssecValidationKey(t, ".")
	child, childSigner := dnssecValidationKey(t, "example.")
	childDS := child.ToDS(mdns.SHA256)
	now := time.Now().UTC().Truncate(time.Second)
	rootSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{root}, now.Add(-time.Minute), now.Add(time.Hour))
	dsSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{childDS}, now.Add(-time.Minute), now.Add(time.Hour))
	childKeySignature := dnssecValidationSignature(t, childSigner, child, []mdns.RR{child}, now.Add(-time.Minute), now.Add(time.Hour))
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
		case question.Name == "." && question.Qtype == mdns.TypeDNSKEY:
			response.Authoritative = true
			response.Answer = []mdns.RR{root, rootSignature}
		case server == rootAddress && question.Name == "example." && question.Qtype == mdns.TypeNS:
			response.Ns = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET}, Ns: "ns.example."}}
			response.Extra = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "ns.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET}, A: []byte{192, 33, 4, 12}}}
		case server == rootAddress && question.Qtype == mdns.TypeDS:
			response.Authoritative = true
			response.Answer = []mdns.RR{childDS, dsSignature}
		case server == childAddress && question.Qtype == mdns.TypeDNSKEY:
			response.Authoritative = true
			response.Answer = []mdns.RR{child, childKeySignature}
		case server == childAddress && question.Name == "example." && question.Qtype == mdns.TypeNS:
			ns, _ := mdns.NewRR("example. 300 IN NS ns.example.")
			nsSignature := dnssecValidationSignature(t, childSigner, child, []mdns.RR{ns}, now.Add(-time.Minute), now.Add(time.Hour))
			response.Authoritative = true
			response.Answer = []mdns.RR{ns, nsSignature}
		case server == rootAddress && question.Name == "www.example." && question.Qtype == mdns.TypeA:
			response.Ns = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET}, Ns: "ns.example."}}
			response.Extra = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "ns.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET}, A: []byte{192, 33, 4, 12}}}
		case server == childAddress && question.Name == "www.example." && question.Qtype == mdns.TypeA:
			response.Authoritative = true
			response.Answer = []mdns.RR{answer, answerSignature}
			response.Answer[0].(*mdns.A).A[3]++
		default:
			return nil, fmt.Errorf("unexpected query %s %s to %s", question.Name, mdns.TypeToString[question.Qtype], server)
		}
		return response, nil
	}, []*mdns.DS{root.ToDS(mdns.SHA256)})
	request := new(mdns.Msg)
	request.SetQuestion("www.example.", mdns.TypeA)
	if _, err := resolver.ResolveMsg(context.Background(), request); !errors.Is(err, ErrDNSSECBogus) {
		t.Fatalf("bogus answer error = %v, want DNSSEC bogus", err)
	}
	request.SetEdns0(1232, true)
	failure := resolver.Resolve(context.Background(), request)
	if failure.Rcode != mdns.RcodeServerFailure || failure.IsEdns0() == nil {
		t.Fatalf("bogus response rcode/EDNS = %d/%v", failure.Rcode, failure.IsEdns0())
	}
	foundBogusEDE := false
	for _, option := range failure.IsEdns0().Option {
		if ede, ok := option.(*mdns.EDNS0_EDE); ok && ede.InfoCode == mdns.ExtendedErrorCodeDNSBogus {
			foundBogusEDE = true
		}
	}
	if !foundBogusEDE {
		t.Fatalf("DNSSEC failure response omitted RFC 8914 DNS Bogus EDE: %v", failure.IsEdns0().Option)
	}
	request.CheckingDisabled = true
	response, err := resolver.ResolveMsg(context.Background(), request)
	if err != nil {
		t.Fatalf("CD query should receive unchecked data: %v", err)
	}
	if response.AuthenticatedData {
		t.Fatal("CD response incorrectly set AD")
	}
}

func TestIterativeResolverReturnsDataBelowAuthenticatedInsecureDelegation(t *testing.T) {
	root, rootSigner := dnssecValidationKey(t, ".")
	now := time.Now().UTC().Truncate(time.Second)
	rootSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{root}, now.Add(-time.Minute), now.Add(time.Hour))
	soa := mustDNSSECProofRR(t, ". 300 IN SOA a.root. hostmaster.root. 1 3600 600 604800 300")
	soaSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{soa}, now.Add(-time.Minute), now.Add(time.Hour))
	nsec := mustDNSSECProofRR(t, "example. 300 IN NSEC z.example. NS RRSIG NSEC")
	nsecSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{nsec}, now.Add(-time.Minute), now.Add(time.Hour))
	ns, _ := mdns.NewRR("example. 300 IN NS ns.example.")
	answer, _ := mdns.NewRR("www.example. 300 IN A 198.41.4.12")
	rootAddress := netip.MustParseAddr("198.41.0.4")
	childAddress := netip.MustParseAddr("192.33.4.12")
	rootHints := &RootHintsManager{servers: []RootServer{{Name: "a.root-servers.net.", Addresses: []netip.Addr{rootAddress}}}}
	resolver := newIterativeResolver(rootHints, func(_ context.Context, request *mdns.Msg, server netip.Addr) (*mdns.Msg, error) {
		question := request.Question[0]
		response := new(mdns.Msg)
		response.SetReply(request)
		switch {
		case question.Name == "." && question.Qtype == mdns.TypeDNSKEY:
			response.Authoritative = true
			response.Answer = []mdns.RR{root, rootSignature}
		case server == rootAddress && question.Name == "example." && question.Qtype == mdns.TypeNS:
			response.Ns = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET}, Ns: "ns.example."}}
			response.Extra = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "ns.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET}, A: []byte{192, 33, 4, 12}}}
		case server == rootAddress && question.Name == "example." && question.Qtype == mdns.TypeDS:
			response.Authoritative = true
			response.Ns = []mdns.RR{soa, soaSignature, nsec, nsecSignature}
		case server == childAddress && question.Name == "example." && question.Qtype == mdns.TypeNS:
			response.Authoritative = true
			response.Answer = []mdns.RR{ns}
		case server == rootAddress && question.Name == "www.example." && question.Qtype == mdns.TypeA:
			response.Ns = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET}, Ns: "ns.example."}}
			response.Extra = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "ns.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET}, A: []byte{192, 33, 4, 12}}}
		case server == childAddress && question.Name == "www.example." && question.Qtype == mdns.TypeA:
			response.Authoritative = true
			response.Answer = []mdns.RR{answer}
		default:
			return nil, fmt.Errorf("unexpected query %s %s to %s", question.Name, mdns.TypeToString[question.Qtype], server)
		}
		return response, nil
	}, []*mdns.DS{root.ToDS(mdns.SHA256)})
	request := new(mdns.Msg)
	request.SetQuestion("www.example.", mdns.TypeA)

	response, err := resolver.ResolveMsg(context.Background(), request)
	if err != nil {
		t.Fatalf("ResolveMsg() error = %v", err)
	}
	if response.AuthenticatedData || len(response.Answer) != 1 || response.Answer[0].Header().Rrtype != mdns.TypeA {
		t.Fatalf("insecure response AD/answer = %t/%v", response.AuthenticatedData, response.Answer)
	}
}

func hasType(records []mdns.RR, rrtype uint16) bool {
	for _, record := range records {
		if record != nil && record.Header() != nil && record.Header().Rrtype == rrtype {
			return true
		}
	}
	return false
}
