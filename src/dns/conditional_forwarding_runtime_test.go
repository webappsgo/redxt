package dns

import (
	"context"
	"net/netip"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestResolveMsgUsesMatchingConditionalForwarderPair(t *testing.T) {
	defaultPair := []UpstreamForwarder{
		{Endpoint: "udp://198.51.100.1:53", Transport: "udp"},
		{Endpoint: "udp://198.51.100.2:53", Transport: "udp"},
	}
	rule := conditionalTestRule("subnet", "192.168.4.0/24")
	resolver := NewIterativeResolver(NewRootHintsManager(), defaultPair...)
	if err := resolver.SetConditionalForwardRules([]ConditionalForwardRule{rule}); err != nil {
		t.Fatalf("SetConditionalForwardRules() error = %v", err)
	}
	var attempted []string
	resolver.forwarderExchange = func(_ context.Context, request *mdns.Msg, forwarder UpstreamForwarder) (*mdns.Msg, error) {
		attempted = append(attempted, forwarder.Endpoint)
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: request.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: netip.MustParseAddr("192.0.2.10").AsSlice()}}
		return response, nil
	}
	request := new(mdns.Msg)
	request.SetQuestion("host.example.net.", mdns.TypeA)
	request.CheckingDisabled = true
	ctx := withRecursiveClientAddress(context.Background(), netip.MustParseAddr("192.168.4.20"))
	response, err := resolver.ResolveMsg(ctx, request)
	if err != nil || response == nil || response.Rcode != mdns.RcodeSuccess {
		t.Fatalf("ResolveMsg() = (%v, %v), want a successful forwarded response", response, err)
	}
	if len(attempted) != 1 || attempted[0] != rule.Primary.Endpoint {
		t.Fatalf("conditional upstream attempts = %v, want only %q", attempted, rule.Primary.Endpoint)
	}
}

func TestResolveMsgFallsBackToConfiguredPairWithoutConditionalMatch(t *testing.T) {
	defaultPair := []UpstreamForwarder{
		{Endpoint: "udp://198.51.100.1:53", Transport: "udp"},
		{Endpoint: "udp://198.51.100.2:53", Transport: "udp"},
	}
	rule := conditionalTestRule("subnet", "192.168.4.0/24")
	resolver := NewIterativeResolver(NewRootHintsManager(), defaultPair...)
	if err := resolver.SetConditionalForwardRules([]ConditionalForwardRule{rule}); err != nil {
		t.Fatalf("SetConditionalForwardRules() error = %v", err)
	}
	var attempted []string
	resolver.forwarderExchange = func(_ context.Context, request *mdns.Msg, forwarder UpstreamForwarder) (*mdns.Msg, error) {
		attempted = append(attempted, forwarder.Endpoint)
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: request.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30}, A: netip.MustParseAddr("192.0.2.11").AsSlice()}}
		return response, nil
	}
	request := new(mdns.Msg)
	request.SetQuestion("host.example.org.", mdns.TypeA)
	request.CheckingDisabled = true
	ctx := withRecursiveClientAddress(context.Background(), netip.MustParseAddr("192.168.5.20"))
	if response, err := resolver.ResolveMsg(ctx, request); err != nil || response == nil || response.Rcode != mdns.RcodeSuccess {
		t.Fatalf("ResolveMsg() = (%v, %v), want a successful default-forwarded response", response, err)
	}
	if len(attempted) != 1 || attempted[0] != defaultPair[0].Endpoint {
		t.Fatalf("default upstream attempts = %v, want only %q", attempted, defaultPair[0].Endpoint)
	}
}

func TestRecursiveCacheSeparatesClientAddressPolicyScopes(t *testing.T) {
	cache := newRecursiveResponseCache()
	request := new(mdns.Msg)
	request.SetQuestion("host.example.net.", mdns.TypeA)
	request.RecursionDesired = true
	calls := 0
	resolver := func(ctx context.Context, query *mdns.Msg) *mdns.Msg {
		calls++
		client := recursiveClientAddress(ctx)
		lastOctet := byte(14)
		if client == netip.MustParseAddr("192.168.5.20") {
			lastOctet = 15
		}
		response := new(mdns.Msg)
		response.SetReply(query)
		response.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: query.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
			A:   []byte{192, 0, 2, lastOctet},
		}}
		return response
	}
	clientA := withRecursiveClientAddress(context.Background(), netip.MustParseAddr("192.168.4.20"))
	clientB := withRecursiveClientAddress(context.Background(), netip.MustParseAddr("192.168.5.20"))
	firstA := cache.resolve(clientA, request, resolver)
	firstB := cache.resolve(clientB, request, resolver)
	secondA := cache.resolve(clientA, request, resolver)
	if calls != 2 {
		t.Fatalf("recursive resolver calls = %d, want 2 for two client policy scopes", calls)
	}
	if got := firstA.Answer[0].(*mdns.A).A.String(); got != "192.0.2.14" {
		t.Fatalf("client A answer = %s, want 192.0.2.14", got)
	}
	if got := firstB.Answer[0].(*mdns.A).A.String(); got != "192.0.2.15" {
		t.Fatalf("client B answer = %s, want 192.0.2.15", got)
	}
	if got := secondA.Answer[0].(*mdns.A).A.String(); got != "192.0.2.14" {
		t.Fatalf("cached client A answer = %s, want 192.0.2.14", got)
	}
}
