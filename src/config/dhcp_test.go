package config

import (
	"testing"
)

func TestDHCPListenersUseFamilyCompatibleAddresses(t *testing.T) {
	cfg := DefaultConfig()
	if got := cfg.DHCPv4Address(); got != "0.0.0.0" {
		t.Fatalf("default DHCPv4 address = %q, want 0.0.0.0", got)
	}
	if got := cfg.DHCPv6Address(); got != "::" {
		t.Fatalf("default DHCPv6 address = %q, want ::", got)
	}
	cfg.Server.Listen = "127.0.0.1"
	if got := cfg.DHCPv6Address(); got != "::" {
		t.Fatalf("DHCPv6 address with IPv4 HTTP listen = %q, want ::", got)
	}
	cfg.DHCPv4.Address = "[192.0.2.20]"
	if got := cfg.DHCPv4Address(); got != "192.0.2.20" {
		t.Fatalf("explicit DHCPv4 address = %q", got)
	}
}

func TestValidateDHCPListenerRejectsWrongFamilyAddress(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DHCPv4.Address = "2001:db8::1"
	cfg.DHCPv6.Address = "192.0.2.1"
	if !cfg.Validate() {
		t.Fatal("Validate() did not report invalid DHCP listener addresses")
	}
	if cfg.DHCPv4.Address != "" || cfg.DHCPv6.Address != "" {
		t.Fatalf("wrong-family DHCP addresses were retained: v4=%q v6=%q", cfg.DHCPv4.Address, cfg.DHCPv6.Address)
	}
}

func TestValidateDHCPv6DUIDCanonicalizesOrClearsInvalidValue(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DHCPv6.ServerDUID = "0004AABB"
	cfg.Validate()
	if cfg.DHCPv6.ServerDUID != "0004aabb" {
		t.Fatalf("canonical DHCPv6 server DUID = %q", cfg.DHCPv6.ServerDUID)
	}
	cfg.DHCPv6.ServerDUID = "not-hex"
	cfg.Validate()
	if cfg.DHCPv6.ServerDUID != "" {
		t.Fatalf("invalid DHCPv6 server DUID was retained: %q", cfg.DHCPv6.ServerDUID)
	}
}

func TestStartupListenerApplyPreservesLoadedDHCPv6DUID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DHCPv6.ServerDUID = "0004aabb"
	StartupSettings{DHCPv6: DHCP{Enabled: true, Port: 547}}.Apply(cfg)
	if cfg.DHCPv6.ServerDUID != "0004aabb" {
		t.Fatalf("early listener settings erased configured DHCPv6 DUID: %q", cfg.DHCPv6.ServerDUID)
	}
}
