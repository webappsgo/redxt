package dns

import (
	"net/netip"
	"reflect"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestExtractRecursiveReferralUsesClosestInBailiwickPublicGlue(t *testing.T) {
	response := new(mdns.Msg)
	response.Ns = []mdns.RR{
		&mdns.NS{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET}, Ns: "ns1.example.com."},
		&mdns.NS{Hdr: mdns.RR_Header{Name: "sub.example.com.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET}, Ns: "ns1.sub.example.com."},
		&mdns.NS{Hdr: mdns.RR_Header{Name: "other.com.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET}, Ns: "ns.other.com."},
	}
	response.Extra = []mdns.RR{
		&mdns.A{Hdr: mdns.RR_Header{Name: "ns1.example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET}, A: []byte{198, 41, 0, 4}},
		&mdns.A{Hdr: mdns.RR_Header{Name: "ns1.example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET}, A: []byte{10, 0, 0, 1}},
		&mdns.AAAA{Hdr: mdns.RR_Header{Name: "ns1.sub.example.com.", Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET}, AAAA: netip.MustParseAddr("2001:503:ba3e::2:30").AsSlice()},
		&mdns.A{Hdr: mdns.RR_Header{Name: "ns.other.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET}, A: []byte{8, 8, 8, 8}},
	}

	referral, ok := extractRecursiveReferral(response, "WWW.sub.Example.com.", "com.")
	if !ok {
		t.Fatal("extractRecursiveReferral() found no delegation")
	}
	if referral.zone != "sub.example.com." {
		t.Fatalf("delegation zone = %q, want closest matching sub.example.com.", referral.zone)
	}
	if !reflect.DeepEqual(referral.names, []string{"ns1.sub.example.com."}) {
		t.Fatalf("nameserver names = %v", referral.names)
	}
	wantAddresses := []netip.Addr{netip.MustParseAddr("2001:503:ba3e::2:30")}
	if !reflect.DeepEqual(referral.addresses, wantAddresses) {
		t.Fatalf("glue addresses = %v, want %v", referral.addresses, wantAddresses)
	}
}

func TestExtractRecursiveReferralLeavesOutOfBailiwickNamesForSeparateLookup(t *testing.T) {
	response := new(mdns.Msg)
	response.Ns = []mdns.RR{
		&mdns.NS{Hdr: mdns.RR_Header{Name: "com.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET}, Ns: "a.gtld-servers.net."},
		&mdns.NS{Hdr: mdns.RR_Header{Name: "com.", Rrtype: mdns.TypeNS, Class: mdns.ClassINET}, Ns: "b.gtld-servers.net."},
	}
	response.Extra = []mdns.RR{
		&mdns.A{Hdr: mdns.RR_Header{Name: "a.gtld-servers.net.", Rrtype: mdns.TypeA, Class: mdns.ClassINET}, A: []byte{198, 41, 0, 4}},
	}

	referral, ok := extractRecursiveReferral(response, "www.example.com.", ".")
	if !ok {
		t.Fatal("extractRecursiveReferral() found no root delegation")
	}
	if len(referral.addresses) != 0 {
		t.Fatalf("out-of-bailiwick glue was accepted: %v", referral.addresses)
	}
	if !reflect.DeepEqual(referral.names, []string{"a.gtld-servers.net.", "b.gtld-servers.net."}) {
		t.Fatalf("out-of-bailiwick nameservers were lost: %v", referral.names)
	}
}

func TestExtractRecursiveReferralRejectsNonReferralResponses(t *testing.T) {
	response := new(mdns.Msg)
	response.Answer = []mdns.RR{
		&mdns.A{Hdr: mdns.RR_Header{Name: "www.example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET}, A: []byte{198, 41, 0, 4}},
	}
	if _, ok := extractRecursiveReferral(response, "www.example.com.", "com."); ok {
		t.Fatal("answer response was parsed as a referral")
	}
	response.Answer = nil
	response.Rcode = mdns.RcodeServerFailure
	if _, ok := extractRecursiveReferral(response, "www.example.com.", "com."); ok {
		t.Fatal("server failure was parsed as a referral")
	}
}
