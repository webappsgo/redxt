package service

import (
	"encoding/json"
	"testing"

	"github.com/webappsgo/redxt/src/dhcpname"
	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
	"github.com/webappsgo/redxt/src/server/store"
)

func TestOrgDHCPFQDNServerFlagsMatchScopeUpdatePolicy(t *testing.T) {
	tests := []struct {
		name   string
		flags  byte
		policy string
		want   byte
	}{
		{name: "disabled policy overrides client server-update request", flags: dhcpname.FlagServer, want: dhcpname.FlagOverride},
		{name: "client no-update request is honored without server updates", flags: dhcpname.FlagNoUpdates, want: dhcpname.FlagNoUpdates},
		{name: "enabled forward update overrides client preference", policy: `{"enabled":true,"forward_zone_id":1}`, want: dhcpname.FlagServer | dhcpname.FlagOverride},
		{name: "matching forward-update responsibility", flags: dhcpname.FlagServer, policy: `{"enabled":true,"forward_zone_id":1}`, want: dhcpname.FlagServer},
		{name: "no-update request is overridden by configured server updates", flags: dhcpname.FlagNoUpdates, policy: `{"enabled":true,"forward_zone_id":1}`, want: dhcpname.FlagServer | dhcpname.FlagOverride},
		{name: "reverse-only update does not claim forward updates", flags: dhcpname.FlagServer, policy: `{"enabled":true,"forward_zone_id":1,"reverse_zone_id":2,"update_forward":false}`, want: dhcpname.FlagOverride},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scope := store.OrgDHCPScope{DNSUpdatePolicy: json.RawMessage(test.policy)}
			got, err := orgDHCPFQDNServerFlags(&dhcpname.ClientFQDN{Flags: test.flags}, scope, orgDHCPv4FQDNFlagSet())
			if err != nil || got != test.want {
				t.Fatalf("orgDHCPFQDNServerFlags() = %#x, %v; want %#x", got, err, test.want)
			}
		})
	}
}

func TestOrgDHCPv6FQDNServerFlagsUseRFC4704Positions(t *testing.T) {
	scope := store.OrgDHCPScope{DNSUpdatePolicy: json.RawMessage(`{"enabled":true,"forward_zone_id":1}`)}
	got, err := orgDHCPFQDNServerFlags(&dhcpname.ClientFQDN{Flags: dhcpname.DHCPv6FlagNoUpdates}, scope, orgDHCPv6FQDNFlagSet())
	want := dhcpname.DHCPv6FlagServer | dhcpname.DHCPv6FlagOverride
	if err != nil || got != want {
		t.Fatalf("DHCPv6 response flags = %#x, %v; want %#x", got, err, want)
	}
	scope.DNSUpdatePolicy = json.RawMessage(`{"enabled":false}`)
	got, err = orgDHCPFQDNServerFlags(&dhcpname.ClientFQDN{Flags: dhcpname.DHCPv6FlagNoUpdates}, scope, orgDHCPv6FQDNFlagSet())
	if err != nil || got != dhcpname.DHCPv6FlagNoUpdates {
		t.Fatalf("DHCPv6 no-update response flags = %#x, %v; want %#x", got, err, dhcpname.DHCPv6FlagNoUpdates)
	}
}

func TestParseOrgDHCPv4ClientFQDNPrefersOption81AndFallsBackToHostName(t *testing.T) {
	fqdn := []byte{dhcpname.FlagEncoding, 0, 0, 4, 'n', 'o', 'd', 'e'}
	hostname := []byte("other-host")
	name, parsed, err := parseOrgDHCPv4ClientFQDN(map[byte][]byte{
		dhcpv4.OptionClientFQDN: fqdn,
		dhcpv4.OptionHostName:   hostname,
	})
	if err != nil || name != "node" || parsed == nil || parsed.Name != "node" {
		t.Fatalf("FQDN selection = (%q, %#v, %v), want option 81 over option 12", name, parsed, err)
	}
	name, parsed, err = parseOrgDHCPv4ClientFQDN(map[byte][]byte{dhcpv4.OptionHostName: hostname})
	if err != nil || name != "other-host" || parsed != nil {
		t.Fatalf("Host Name fallback = (%q, %#v, %v)", name, parsed, err)
	}
	if _, _, err := parseOrgDHCPv4ClientFQDN(map[byte][]byte{
		dhcpv4.OptionClientFQDN: {dhcpname.FlagEncoding, 0, 0, 4, 'n'},
		dhcpv4.OptionHostName:   hostname,
	}); err == nil {
		t.Fatal("malformed Client FQDN fell back to Host Name")
	}
}

func TestParseOrgDHCPv6ClientFQDNValidatesMessageAndSingleton(t *testing.T) {
	name, parsed, err := parseOrgDHCPv6ClientFQDN([]dhcpv6.Option{
		{Code: dhcpv6.OptionClientFQDN, Data: []byte{0, 4, 'n', 'o', 'd', 'e'}},
	}, dhcpv6.MessageSolicit)
	if err != nil || name != "node" || parsed == nil {
		t.Fatalf("valid FQDN = (%q, %#v, %v)", name, parsed, err)
	}
	for _, options := range [][]dhcpv6.Option{
		{{Code: dhcpv6.OptionClientFQDN, Data: []byte{0}}, {Code: dhcpv6.OptionClientFQDN, Data: []byte{0}}},
		{{Code: dhcpv6.OptionClientFQDN, Data: []byte{0}}},
	} {
		if _, _, err := parseOrgDHCPv6ClientFQDN(options, dhcpv6.MessageRelease); err == nil {
			t.Fatalf("Client FQDN options %v were accepted in DHCPRELEASE", options)
		}
	}
}

func TestDHCPv6OptionRequestedRejectsMalformedOptionRequest(t *testing.T) {
	want := dhcpv6.OptionClientFQDN
	if !dhcpv6OptionRequested([]dhcpv6.Option{{Code: dhcpv6.OptionRequest, Data: []byte{0, byte(want)}}}, want) {
		t.Fatal("valid ORO did not report requested Client FQDN")
	}
	for _, options := range [][]dhcpv6.Option{
		{{Code: dhcpv6.OptionRequest, Data: []byte{0}}},
		{{Code: dhcpv6.OptionRequest, Data: []byte{0, byte(want)}}, {Code: dhcpv6.OptionRequest, Data: []byte{0, byte(want)}}},
	} {
		if dhcpv6OptionRequested(options, want) {
			t.Fatalf("malformed ORO %v was accepted", options)
		}
	}
}
