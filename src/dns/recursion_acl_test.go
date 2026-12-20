package dns

import (
	"context"
	"net"
	"net/netip"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestRecursionACLDefaultsToPrivateRangesAndConfiguredCIDRs(t *testing.T) {
	acl, err := NewRecursionACL([]string{"198.51.100.0/24", "2001:db8:1234::/48"})
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"10.1.2.3", "172.16.0.1", "192.168.5.4", "fc00::1", "198.51.100.12", "2001:db8:1234::5"} {
		if !acl.Allows(netip.MustParseAddr(address)) {
			t.Errorf("ACL rejected allowed address %s", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "2001:4860:4860::8888", "169.254.1.1", "fe80::1"} {
		if acl.Allows(netip.MustParseAddr(address)) {
			t.Errorf("ACL allowed disallowed address %s", address)
		}
	}
}

func TestRecursionACLExplicitAnyAndValidation(t *testing.T) {
	acl, err := NewRecursionACL([]string{"any"})
	if err != nil {
		t.Fatal(err)
	}
	if !acl.Allows(netip.MustParseAddr("8.8.8.8")) || !acl.Allows(netip.MustParseAddr("2001:4860:4860::8888")) {
		t.Fatal("explicit any did not allow public IPv4 and IPv6 clients")
	}
	for _, values := range [][]string{{"any", "10.0.0.0/8"}, {"10.1.1.0/16"}, {"not-a-cidr"}, {"::ffff:192.0.2.0/120"}} {
		if _, err := NewRecursionACL(values); err == nil {
			t.Errorf("NewRecursionACL(%v) succeeded", values)
		}
	}
	var nilACL *RecursionACL
	if nilACL.Allows(netip.MustParseAddr("10.0.0.1")) || nilACL.Allows(netip.Addr{}) {
		t.Fatal("nil ACL allowed a client")
	}
}

func TestServeDNSRecursesOnlyForAllowedUnownedNames(t *testing.T) {
	acl, err := NewRecursionACL(nil)
	if err != nil {
		t.Fatal(err)
	}
	server := NewAuthoritativeWithSource(testZoneSource{})
	called := 0
	server.SetRecursiveResolver(func(_ context.Context, request *mdns.Msg) *mdns.Msg {
		called++
		response := new(mdns.Msg)
		response.SetReply(request)
		response.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: request.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.44").To4(),
		}}
		return response
	}, acl)

	privateWriter := &captureDNSResponseWriter{network: "udp", remote: &net.UDPAddr{IP: net.ParseIP("10.2.3.4"), Port: 53000}}
	server.ServeDNS(privateWriter, query("www.example.net", mdns.TypeA))
	if called != 1 || privateWriter.response.Rcode != mdns.RcodeSuccess || !privateWriter.response.RecursionAvailable || privateWriter.response.Authoritative {
		t.Fatalf("private recursive response: called=%d response=%+v", called, privateWriter.response)
	}

	publicWriter := &captureDNSResponseWriter{network: "udp", remote: &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53000}}
	server.ServeDNS(publicWriter, query("www.example.net", mdns.TypeA))
	if called != 1 || publicWriter.response.Rcode != mdns.RcodeRefused || publicWriter.response.RecursionAvailable {
		t.Fatalf("public recursion response: called=%d response=%+v", called, publicWriter.response)
	}
}

func TestServeDNSAuthoritativeAnswerPrecedesRecursion(t *testing.T) {
	server := testAuthoritative(Record{Name: "www", Type: "A", TTL: 60, RData: "192.0.2.8", Healthy: true})
	acl, err := NewRecursionACL([]string{"any"})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	server.SetRecursiveResolver(func(_ context.Context, request *mdns.Msg) *mdns.Msg {
		called = true
		response := new(mdns.Msg)
		response.SetReply(request)
		return response
	}, acl)
	writer := &captureDNSResponseWriter{network: "udp", remote: &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53000}}
	server.ServeDNS(writer, query("www.example.com", mdns.TypeA))
	if called || writer.response.Rcode != mdns.RcodeSuccess || !writer.response.Authoritative || writer.response.RecursionAvailable {
		t.Fatalf("authoritative precedence response: called=%t response=%+v", called, writer.response)
	}
}
