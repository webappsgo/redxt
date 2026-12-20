package admin

import (
	"context"
	"net"
	"testing"
)

func TestValidClusterNodeID(t *testing.T) {
	tests := []struct {
		id   string
		want bool
	}{
		{"a", true}, {"1", true}, {"node-1", true}, {"a" + string(make([]byte, 62)), false},
		{"-node", false}, {"node-", false}, {"Node", false}, {"node_1", false}, {"", false},
	}
	for _, test := range tests {
		if got := validClusterNodeID(test.id); got != test.want {
			t.Errorf("validClusterNodeID(%q) = %v, want %v", test.id, got, test.want)
		}
	}
}

func TestGloballyReachableClusterIPUsesSharedIANAReachability(t *testing.T) {
	for _, raw := range []string{"100.64.0.1", "192.0.2.1", "198.18.0.1", "203.0.113.10", "2001:db8::1", "3fff::1"} {
		if globallyReachableClusterIP(net.ParseIP(raw)) {
			t.Errorf("globallyReachableClusterIP(%q) unexpectedly accepted", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "192.0.0.9", "2001:3::1"} {
		if !globallyReachableClusterIP(net.ParseIP(raw)) {
			t.Errorf("globallyReachableClusterIP(%q) rejected a globally reachable address", raw)
		}
	}
}

func TestValidateClusterPublicURLRejectsNonOriginsBeforeNetwork(t *testing.T) {
	for _, raw := range []string{
		"http://node.example.com", "https://user@node.example.com", "https://node.example.com/path",
		"https://node.example.com?query=1", "https://node.example.com#fragment", "https://node",
		"https://127.0.0.1", "https://node.example.com.test",
	} {
		if err := validateClusterPublicURL(context.Background(), raw); err == nil {
			t.Errorf("validateClusterPublicURL(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestClusterPeerHTTPClientRejectsUnsafeOriginsBeforeDNS(t *testing.T) {
	for _, raw := range []string{
		"http://node.example.com", "https://user@node.example.com", "https://node.example.com/path",
		"https://node.example.com?query=1", "https://127.0.0.1", "https://node.local",
	} {
		if client, origin, err := ClusterPeerHTTPClient(context.Background(), raw); err == nil || client != nil || origin != nil {
			t.Errorf("ClusterPeerHTTPClient(%q) = (%v, %v, %v), want rejection", raw, client, origin, err)
		}
	}
}
