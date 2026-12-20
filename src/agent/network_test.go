package main

import (
	"net"
	"slices"
	"testing"
	"time"
)

func TestCurrentAgentNetworkAddressesExcludeLoopbackAndNonUnicast(t *testing.T) {
	addresses, err := currentAgentNetworkAddresses()
	if err != nil {
		t.Fatalf("currentAgentNetworkAddresses: %v", err)
	}
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			t.Errorf("reported address %q is not an eligible unicast address", address)
		}
	}
	for i := 1; i < len(addresses); i++ {
		if addresses[i-1] >= addresses[i] {
			t.Errorf("addresses are not sorted and unique: %v", addresses)
		}
	}
}

func TestCanonicalAgentInterfaceAddress(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
		ok    bool
	}{
		{name: "IPv4", input: "192.0.2.10/24", want: "192.0.2.10", ok: true},
		{name: "IPv6", input: "2001:db8::10/64", want: "2001:db8::10", ok: true},
		{name: "link local IPv6", input: "fe80::10/64", want: "fe80::10", ok: true},
		{name: "IPv4 mapped loopback", input: "::ffff:127.0.0.1/128"},
		{name: "IPv6 loopback", input: "::1/128"},
		{name: "IPv4 loopback", input: "127.0.0.2/8"},
		{name: "unspecified", input: "::/0"},
		{name: "multicast", input: "ff02::1/128"},
		{name: "invalid", input: "not-an-address"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := canonicalAgentInterfaceAddress(test.input)
			if got != test.want || ok != test.ok {
				t.Fatalf("canonicalAgentInterfaceAddress(%q) = (%q, %v), want (%q, %v)", test.input, got, ok, test.want, test.ok)
			}
		})
	}
}

func TestHeartbeatPayloadIncludesReportedNetworkAddressesWhenAvailable(t *testing.T) {
	payload := heartbeatPayloadWithPublicAddresses(&Config{}, 30, 15, "", "", []string{"203.0.113.9", "2001:db8::9"}, []string{"192.168.2.10", "fe80::10"})
	addresses, ok := payload["network_addresses"].([]string)
	if !ok {
		t.Fatalf("network_addresses has type %T, want []string", payload["network_addresses"])
	}
	if len(addresses) != 2 || addresses[0] != "192.168.2.10" || addresses[1] != "fe80::10" {
		t.Fatalf("reported network addresses = %v", addresses)
	}
	publicAddresses, ok := payload["public_addresses"].([]string)
	if !ok {
		t.Fatalf("public_addresses has type %T, want []string", payload["public_addresses"])
	}
	if len(publicAddresses) != 2 || publicAddresses[0] != "203.0.113.9" || publicAddresses[1] != "2001:db8::9" {
		t.Fatalf("reported public addresses = %v", publicAddresses)
	}
}

func TestPublicAddressRefreshClearsStaleResults(t *testing.T) {
	agentPublicAddressCache.Lock()
	previousAddresses := slices.Clone(agentPublicAddressCache.addresses)
	previousUpdatedAt := agentPublicAddressCache.updatedAt
	defer func() {
		agentPublicAddressCache.addresses = previousAddresses
		agentPublicAddressCache.updatedAt = previousUpdatedAt
		agentPublicAddressCache.Unlock()
	}()
	agentPublicAddressCache.addresses = []string{"198.51.100.20", "2001:db8::20"}
	agentPublicAddressCache.updatedAt = time.Unix(1, 0)

	updatedAt := time.Unix(2, 0)
	if got := refreshAgentPublicAddressCache("", "", updatedAt); len(got) != 0 {
		t.Fatalf("empty public-IP refresh retained stale addresses: %v", got)
	}
	if len(agentPublicAddressCache.addresses) != 0 || !agentPublicAddressCache.updatedAt.Equal(updatedAt) {
		t.Fatalf("public-IP cache after empty refresh = (%v, %v), want empty at %v", agentPublicAddressCache.addresses, agentPublicAddressCache.updatedAt, updatedAt)
	}
}
