package netaddr

import (
	"net/netip"
	"testing"
)

func TestIsGloballyReachableUsesMostSpecificSpecialPurposeRange(t *testing.T) {
	tests := []struct {
		address string
		want    bool
	}{
		{address: "1.1.1.1", want: true},
		{address: "203.0.113.1"},
		{address: "198.18.0.1"},
		{address: "192.0.0.8"},
		{address: "192.0.0.9", want: true},
		{address: "2001:db8::1"},
		{address: "2001:3::1", want: true},
		{address: "3fff::1"},
		{address: "64:ff9b::808:808", want: true},
		{address: "64:ff9b::a00:1"},
	}
	for _, test := range tests {
		t.Run(test.address, func(t *testing.T) {
			if got := IsGloballyReachable(netip.MustParseAddr(test.address)); got != test.want {
				t.Fatalf("IsGloballyReachable(%s) = %v, want %v", test.address, got, test.want)
			}
		})
	}
}

func TestIsGloballyReachableRejectsInvalidAddress(t *testing.T) {
	if IsGloballyReachable(netip.Addr{}) {
		t.Fatal("invalid address was considered globally reachable")
	}
}
