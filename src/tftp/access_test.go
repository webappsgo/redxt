package tftp

import (
	"net"
	"testing"
	"time"
)

func TestDefaultSourcePolicyAllowsPrivateRanges(t *testing.T) {
	policy := DefaultSourcePolicy()
	tests := []struct {
		address string
		want    bool
	}{
		{address: "10.20.30.40", want: true},
		{address: "172.16.0.1", want: true},
		{address: "172.31.255.254", want: true},
		{address: "172.32.0.1", want: false},
		{address: "192.168.4.19", want: true},
		{address: "fc00::1", want: true},
		{address: "fdff::1", want: true},
		{address: "fe80::1", want: false},
		{address: "8.8.8.8", want: false},
	}
	for _, test := range tests {
		t.Run(test.address, func(t *testing.T) {
			ip := net.ParseIP(test.address)
			if got := policy.Allows(ip); got != test.want {
				t.Fatalf("Allows(%q) = %t, want %t", test.address, got, test.want)
			}
		})
	}
}

func TestParseSourcePolicyAllAlias(t *testing.T) {
	policy, err := ParseSourcePolicy([]string{"all"})
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"8.8.8.8", "2001:4860:4860::8888", "127.0.0.1", "::1"} {
		if !policy.Allows(net.ParseIP(address)) {
			t.Errorf("all policy rejected %q", address)
		}
	}
}

func TestParseSourcePolicyCustomCIDRsAndBareAddresses(t *testing.T) {
	policy, err := ParseSourcePolicy([]string{
		" 192.168.4.19/24 ",
		"2001:db8:1234:5678::/64",
		"198.51.100.7",
		"192.168.4.0/24",
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		address string
		want    bool
	}{
		{address: "192.168.4.1", want: true},
		{address: "192.168.5.1", want: false},
		{address: "2001:db8:1234:5678::abcd", want: true},
		{address: "2001:db8:1234:5679::1", want: false},
		{address: "198.51.100.7", want: true},
		{address: "198.51.100.8", want: false},
	}
	for _, test := range tests {
		if got := policy.Allows(net.ParseIP(test.address)); got != test.want {
			t.Errorf("Allows(%q) = %t, want %t", test.address, got, test.want)
		}
	}
}

func TestParseSourcePolicyDefaultsWhenEmpty(t *testing.T) {
	policy, err := ParseSourcePolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !policy.Allows(net.ParseIP("192.168.1.1")) || policy.Allows(net.ParseIP("203.0.113.1")) {
		t.Fatal("empty policy did not resolve to the private-range default")
	}
}

func TestParseSourcePolicyRejectsInvalidOrMixedAliases(t *testing.T) {
	tests := [][]string{
		{"0.0.0.0/64"},
		{"::/*"},
		{"192.168.4.0/33"},
		{"2001:db8::/129"},
		{"all", "192.168.4.0/24"},
		{"private", "192.168.4.0/24"},
	}
	for _, entries := range tests {
		t.Run(entries[0], func(t *testing.T) {
			if _, err := ParseSourcePolicy(entries); err == nil {
				t.Fatalf("ParseSourcePolicy(%q) succeeded; want an error", entries)
			}
		})
	}
}

func TestSourcePolicyRejectsNilIP(t *testing.T) {
	if DefaultSourcePolicy().Allows(nil) {
		t.Fatal("default source policy allowed a nil IP")
	}
}

func TestWithExpiringAddressesAllowsUntilFreshnessExpires(t *testing.T) {
	base, err := ParseSourcePolicy([]string{"203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := WithExpiringAddresses(base, []TimedAddress{{Address: "8.8.8.8", ExpiresAt: time.Now().Add(time.Minute)}})
	if err != nil {
		t.Fatal(err)
	}
	if !policy.Allows(net.ParseIP("8.8.8.8")) || !policy.Allows(net.ParseIP("203.0.113.9")) || policy.Allows(net.ParseIP("8.8.4.4")) {
		t.Fatal("expiring source policy did not preserve operator CIDRs and add only the reported host")
	}
	expired, err := WithExpiringAddresses(base, []TimedAddress{{Address: "8.8.8.8", ExpiresAt: time.Now().Add(-time.Second)}})
	if err != nil {
		t.Fatal(err)
	}
	if expired.Allows(net.ParseIP("8.8.8.8")) {
		t.Fatal("expired agent address remained authorized")
	}
}

func TestWithExpiringAddressesRejectsUnsafeEntries(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "invalid"} {
		if _, err := WithExpiringAddresses(DefaultSourcePolicy(), []TimedAddress{{Address: address, ExpiresAt: time.Now().Add(time.Minute)}}); err == nil {
			t.Errorf("WithExpiringAddresses(%q) succeeded; want error", address)
		}
	}
}

func TestWithExpiringNetworksRetainsSiteAssignmentsAndExpires(t *testing.T) {
	base := DefaultSourcePolicy()
	expires := time.Now().Add(time.Minute)
	assignments := []TimedNetwork{
		{Network: "192.168.2.0/24", AgentID: "agent-a", SiteID: "site-a", InterfaceName: "eth0", ExpiresAt: expires},
		{Network: "192.168.2.0/24", AgentID: "agent-b", SiteID: "site-b", InterfaceName: "eth1", ExpiresAt: expires},
	}
	policy, err := WithExpiringNetworks(base, assignments)
	if err != nil {
		t.Fatalf("WithExpiringNetworks: %v", err)
	}
	if len(policy.expiringNetworks) != 2 {
		t.Fatalf("retained assignment count = %d, want both isolated site assignments", len(policy.expiringNetworks))
	}
	if !policy.Allows(net.ParseIP("192.168.2.25")) {
		t.Fatal("active relay client network was not authorized")
	}
	expired, err := WithExpiringNetworks(base, []TimedNetwork{{
		Network: "2001:db8:2::/64", AgentID: "agent-v6", SiteID: "site-v6", InterfaceName: "eth2", ExpiresAt: time.Now().Add(-time.Second),
	}})
	if err != nil {
		t.Fatalf("WithExpiringNetworks expired: %v", err)
	}
	if expired.Allows(net.ParseIP("2001:db8:2::25")) {
		t.Fatal("expired relay client network remained authorized")
	}
}

func TestWithExpiringNetworksRejectsIncompleteAssignments(t *testing.T) {
	for _, item := range []TimedNetwork{
		{Network: "192.168.2.0/24", SiteID: "site", InterfaceName: "eth0", ExpiresAt: time.Now().Add(time.Minute)},
		{Network: "192.168.2.0/24", AgentID: "agent", InterfaceName: "eth0", ExpiresAt: time.Now().Add(time.Minute)},
		{Network: "192.168.2.0/24", AgentID: "agent", SiteID: "site", ExpiresAt: time.Now().Add(time.Minute)},
		{Network: "invalid", AgentID: "agent", SiteID: "site", InterfaceName: "eth0", ExpiresAt: time.Now().Add(time.Minute)},
	} {
		if _, err := WithExpiringNetworks(DefaultSourcePolicy(), []TimedNetwork{item}); err == nil {
			t.Errorf("WithExpiringNetworks(%+v) succeeded; want validation error", item)
		}
	}
}

func TestNormalizeSourcePolicy(t *testing.T) {
	for _, test := range []struct {
		name    string
		entries []string
		mode    string
		cidrs   []string
		invalid bool
	}{
		{name: "default", mode: "private"},
		{name: "private alias", entries: []string{"PRIVATE"}, mode: "private"},
		{name: "all alias", entries: []string{"all"}, mode: "all"},
		{name: "custom", entries: []string{"2001:db8::/64", "192.168.4.0/24", "192.168.4.1"}, mode: "custom", cidrs: []string{"192.168.4.0/24", "192.168.4.1/32", "2001:db8::/64"}},
		{name: "invalid", entries: []string{"all", "192.168.4.0/24"}, invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			mode, cidrs, err := NormalizeSourcePolicy(test.entries)
			if (err != nil) != test.invalid {
				t.Fatalf("NormalizeSourcePolicy() error = %v, invalid = %t", err, test.invalid)
			}
			if err != nil {
				return
			}
			if mode != test.mode {
				t.Errorf("mode = %q, want %q", mode, test.mode)
			}
			if len(cidrs) != len(test.cidrs) {
				t.Fatalf("cidrs = %v, want %v", cidrs, test.cidrs)
			}
			for i := range cidrs {
				if cidrs[i] != test.cidrs[i] {
					t.Errorf("cidrs = %v, want %v", cidrs, test.cidrs)
					break
				}
			}
		})
	}
}
