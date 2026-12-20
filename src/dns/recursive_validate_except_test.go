package dns

import (
	"context"
	"fmt"
	"net/netip"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestRecursiveDNSSECValidationExceptMatchesOnlyOverlaySuffixes(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{name: "onion.", want: true},
		{name: "host.onion.", want: true},
		{name: "HOST.ONION.", want: true},
		{name: "exit.", want: true},
		{name: "node.exit.", want: true},
		{name: "notonion.", want: false},
		{name: "onion.example.", want: false},
		{name: "example.", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := recursiveDNSSECValidationExcept(test.name); got != test.want {
				t.Fatalf("recursiveDNSSECValidationExcept(%q) = %t, want %t", test.name, got, test.want)
			}
		})
	}
}

func TestIterativeResolverSkipsDNSSECValidationForOverlaySuffixes(t *testing.T) {
	rootAddress := netip.MustParseAddr("198.41.0.4")
	rootHints := &RootHintsManager{servers: []RootServer{{Name: "a.root-servers.net.", Addresses: []netip.Addr{rootAddress}}}}
	var questions []mdns.Question
	resolver := newIterativeResolver(rootHints, func(_ context.Context, request *mdns.Msg, server netip.Addr) (*mdns.Msg, error) {
		if server != rootAddress {
			return nil, fmt.Errorf("unexpected server %s", server)
		}
		question := request.Question[0]
		questions = append(questions, question)
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Authoritative = true
		if question.Qtype == mdns.TypeNS {
			response.Answer = []mdns.RR{&mdns.NS{Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeNS, Class: mdns.ClassINET, Ttl: 300}, Ns: "ns.onion."}}
			return response, nil
		}
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: question.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300}, A: []byte{192, 0, 2, 23}}}
		return response, nil
	}, nil)
	request := new(mdns.Msg)
	request.SetQuestion("host.onion.", mdns.TypeA)
	request.SetEdns0(1232, true)

	response, err := resolver.ResolveMsg(context.Background(), request)
	if err != nil {
		t.Fatalf("ResolveMsg() error = %v", err)
	}
	if response.AuthenticatedData {
		t.Fatal("validate-except response incorrectly set AD")
	}
	if len(questions) != 2 || questions[0].Name != "onion." || questions[1].Name != "host.onion." {
		t.Fatalf("queries = %v, want minimized onion NS then host.onion A", questions)
	}
}
