package dns

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestSetNegativeTrustAnchorsAndExpiry(t *testing.T) {
	resolver := newIterativeResolver(nil, nil, nil)
	now := time.Now().UTC().Truncate(time.Second)
	anchor := NegativeTrustAnchor{Zone: "Broken.Example", Reason: "Confirmed DNSSEC signing failure",
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	changed, err := resolver.SetNegativeTrustAnchors([]NegativeTrustAnchor{anchor})
	if err != nil || len(changed) != 1 || changed[0] != "broken.example." {
		t.Fatalf("SetNegativeTrustAnchors() = %v, %v; want canonical zone", changed, err)
	}
	if !resolver.dnssecValidationExcept("www.broken.example.", now, false) ||
		resolver.dnssecValidationExcept("broken-example.", now, false) {
		t.Fatal("negative trust anchor did not match only its zone and descendants")
	}
	if resolver.dnssecValidationExcept("www.broken.example.", now, true) {
		t.Fatal("explicit NTA bypass did not restore DNSSEC validation")
	}
	if resolver.dnssecValidationExcept("www.broken.example.", anchor.ExpiresAt, false) {
		t.Fatal("expired negative trust anchor remained active")
	}
	if !resolver.dnssecValidationExcept("host.onion.", now, true) {
		t.Fatal("automatic onion validate-except was removed by NTA bypass")
	}
}

func TestRevalidateNegativeTrustAnchorsRemovesExpiredEntries(t *testing.T) {
	resolver := newIterativeResolver(nil, nil, nil)
	now := time.Now().UTC()
	anchor := NegativeTrustAnchor{Zone: "expired.example.", Reason: "Confirmed DNSSEC signing failure",
		CreatedAt: now.Add(-7*24*time.Hour - time.Second), ExpiresAt: now.Add(-time.Second)}
	if _, err := resolver.SetNegativeTrustAnchors([]NegativeTrustAnchor{anchor}); err != nil {
		t.Fatalf("SetNegativeTrustAnchors(): %v", err)
	}
	removed := resolver.RevalidateNegativeTrustAnchors(context.Background())
	if len(removed) != 1 || removed[0] != anchor.Zone || len(resolver.NegativeTrustAnchors()) != 0 {
		t.Fatalf("expired NTA removal = %v; remaining=%v", removed, resolver.NegativeTrustAnchors())
	}
}

func TestValidNTARecoverySOAResponse(t *testing.T) {
	response := new(mdns.Msg)
	response.Response = true
	response.AuthenticatedData = true
	response.Question = []mdns.Question{{Name: "example.", Qtype: mdns.TypeSOA, Qclass: mdns.ClassINET}}
	response.Answer = []mdns.RR{&mdns.SOA{Hdr: mdns.RR_Header{Name: "example.", Rrtype: mdns.TypeSOA}}}
	if !validNTARecoverySOAResponse("example.", response) || validNTARecoverySOAResponse("other.", response) {
		t.Fatal("SOA recovery response did not require owner-zone data")
	}
	response.AuthenticatedData = false
	if validNTARecoverySOAResponse("example.", response) {
		t.Fatal("insecure SOA response was accepted as NTA recovery")
	}
	response.AuthenticatedData = true
	response.Question[0].Qtype = mdns.TypeA
	if validNTARecoverySOAResponse("example.", response) {
		t.Fatal("non-SOA query was accepted as NTA recovery")
	}
}

func TestNegativeTrustAnchorDisablesValidationWithoutSettingAD(t *testing.T) {
	rootAddress := netip.MustParseAddr("198.41.0.4")
	rootHints := &RootHintsManager{servers: []RootServer{{Name: "a.root-servers.net.", Addresses: []netip.Addr{rootAddress}}}}
	resolver := newIterativeResolver(rootHints, func(context.Context, *mdns.Msg, netip.Addr) (*mdns.Msg, error) {
		return nil, ErrRecursiveResolution
	}, nil)
	resolver.forwarders = []UpstreamForwarder{{Endpoint: "udp://1.1.1.1:53", Transport: "udp"}}
	resolver.forwarderExchange = func(_ context.Context, request *mdns.Msg, _ UpstreamForwarder) (*mdns.Msg, error) {
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: request.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 9)}}
		return response, nil
	}
	now := time.Now().UTC()
	_, err := resolver.SetNegativeTrustAnchors([]NegativeTrustAnchor{{Zone: "example.", Reason: "Confirmed DNSSEC signing failure",
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}})
	if err != nil {
		t.Fatalf("SetNegativeTrustAnchors(): %v", err)
	}
	request := new(mdns.Msg)
	request.SetQuestion("www.example.", mdns.TypeA)
	request.SetEdns0(1232, true)
	response, err := resolver.ResolveMsg(context.Background(), request)
	if err != nil || response.AuthenticatedData {
		t.Fatalf("NTA response = %+v, %v; want unchecked answer without AD", response, err)
	}
	if _, err := resolver.SetNegativeTrustAnchors(nil); err != nil {
		t.Fatalf("remove NTA: %v", err)
	}
	if response, err := resolver.ResolveMsg(context.Background(), request); err == nil || response != nil {
		t.Fatalf("unsigned response remained trusted after NTA removal: response=%v error=%v", response, err)
	}
}
