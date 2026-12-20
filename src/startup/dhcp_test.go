package startup

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestDHCPServerDUIDIsStableAndValidUUIDType(t *testing.T) {
	first := dhcpServerDUID("node-one")
	second := dhcpServerDUID("node-one")
	other := dhcpServerDUID("node-two")
	if len(first) != 18 || first[0] != 0 || first[1] != 4 {
		t.Fatalf("DUID = %x, want an 18-byte DUID-UUID", first)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("same node identity produced different DUIDs")
	}
	if bytes.Equal(first, other) {
		t.Fatal("different node identities produced the same DUID")
	}
	if first[8]>>4 != 5 || first[10]>>6 != 2 {
		t.Fatalf("UUID version/variant bits are invalid: %x", first[2:])
	}
}

func TestConfiguredDHCPServerDUIDPreservesOperatorValue(t *testing.T) {
	got, err := configuredDHCPServerDUID("0004aabb", "node-one")
	if err != nil || !bytes.Equal(got, []byte{0, 4, 0xaa, 0xbb}) {
		t.Fatalf("configured DUID = %x, %v", got, err)
	}
	if _, err := configuredDHCPServerDUID("01", "node-one"); err == nil {
		t.Fatal("short configured DUID was accepted")
	}
}

func TestConfiguredDHCPServerAddressRequiresExplicitUsableFamilyAddress(t *testing.T) {
	if got := configuredDHCPServerAddress("", "ipv4"); got.IsValid() {
		t.Fatalf("missing IPv4 advertised address = %s, want invalid", got)
	}
	if got := configuredDHCPServerAddress("0.0.0.0", "ipv4"); got.IsValid() {
		t.Fatalf("wildcard IPv4 advertised address = %s, want invalid", got)
	}
	if got := configuredDHCPServerAddress("2001:db8::1", "ipv4"); got.IsValid() {
		t.Fatalf("wrong-family advertised address = %s, want invalid", got)
	}
	if got := configuredDHCPServerAddress("192.168.4.1", "ipv4"); got != netip.MustParseAddr("192.168.4.1") {
		t.Fatalf("valid IPv4 advertised address = %s", got)
	}
}
