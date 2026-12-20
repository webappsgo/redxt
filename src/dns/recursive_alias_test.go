package dns

import (
	"errors"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestFollowRecursiveAliasesCombinesSecureCNAMEChain(t *testing.T) {
	first := mustDNSSECProofRR(t, "www.example. 300 IN CNAME alias.example.")
	second := mustDNSSECProofRR(t, "alias.example. 120 IN CNAME final.example.")
	answer := mustDNSSECProofRR(t, "final.example. 60 IN A 192.0.2.42")
	initial := new(mdns.Msg)
	initial.Answer = []mdns.RR{first}
	question := mdns.Question{Name: "www.example.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET}
	var lookups []string
	result, secure, err := followRecursiveAliases(question, initial, true, func(target mdns.Question) (*mdns.Msg, bool, error) {
		lookups = append(lookups, target.Name)
		response := new(mdns.Msg)
		switch target.Name {
		case "alias.example.":
			response.Answer = []mdns.RR{second}
			return response, true, nil
		case "final.example.":
			response.Answer = []mdns.RR{answer}
			return response, false, nil
		default:
			t.Fatalf("unexpected target lookup %q", target.Name)
			return nil, false, ErrRecursiveResolution
		}
	})
	if err != nil {
		t.Fatalf("followRecursiveAliases() error = %v", err)
	}
	if secure {
		t.Fatal("chain is secure although one target lookup was insecure")
	}
	if len(lookups) != 2 || lookups[0] != "alias.example." || lookups[1] != "final.example." {
		t.Fatalf("lookups = %v", lookups)
	}
	if len(result.Answer) != 3 || result.Answer[0].Header().Rrtype != mdns.TypeCNAME ||
		result.Answer[1].Header().Rrtype != mdns.TypeCNAME || result.Answer[2].Header().Rrtype != mdns.TypeA {
		t.Fatalf("combined answer = %v", result.Answer)
	}
}

func TestFollowRecursiveAliasesResolvesDNAMEAndSynthesizesCNAME(t *testing.T) {
	dname := mustDNSSECProofRR(t, "sub.example. 300 IN DNAME target.example.net.")
	initial := new(mdns.Msg)
	initial.Answer = []mdns.RR{dname}
	question := mdns.Question{Name: "host.sub.example.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET}
	result, _, err := followRecursiveAliases(question, initial, true, func(target mdns.Question) (*mdns.Msg, bool, error) {
		if target.Name != "host.target.example.net." {
			t.Fatalf("DNAME target = %q", target.Name)
		}
		response := new(mdns.Msg)
		response.Answer = []mdns.RR{mustDNSSECProofRR(t, "host.target.example.net. 60 IN A 192.0.2.43")}
		return response, true, nil
	})
	if err != nil {
		t.Fatalf("followRecursiveAliases() error = %v", err)
	}
	if len(result.Answer) != 3 || result.Answer[0].Header().Rrtype != mdns.TypeDNAME ||
		result.Answer[1].Header().Rrtype != mdns.TypeCNAME || result.Answer[2].Header().Rrtype != mdns.TypeA {
		t.Fatalf("DNAME answer = %v", result.Answer)
	}
	if got := result.Answer[1].(*mdns.CNAME).Target; got != "host.target.example.net." {
		t.Fatalf("synthesized CNAME target = %q", got)
	}
}

func TestFollowRecursiveAliasesStopsLoops(t *testing.T) {
	initial := new(mdns.Msg)
	initial.Answer = []mdns.RR{mustDNSSECProofRR(t, "www.example. 60 IN CNAME alias.example.")}
	question := mdns.Question{Name: "www.example.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET}
	_, _, err := followRecursiveAliases(question, initial, true, func(target mdns.Question) (*mdns.Msg, bool, error) {
		response := new(mdns.Msg)
		response.Answer = []mdns.RR{mustDNSSECProofRR(t, "alias.example. 60 IN CNAME www.example.")}
		return response, true, nil
	})
	if !errors.Is(err, ErrRecursiveAliasLoop) {
		t.Fatalf("loop error = %v, want recursive alias loop", err)
	}
}
