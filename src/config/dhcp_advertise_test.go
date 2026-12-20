package config

import "testing"

func TestValidateDHCPAdvertiseAddressRequiresUsableMatchingFamily(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DHCPv4.AdvertiseAddress = "192.168.4.1"
	cfg.DHCPv6.AdvertiseAddress = "2001:db8:1234::1"
	cfg.Validate()
	if cfg.DHCPv4.AdvertiseAddress != "192.168.4.1" || cfg.DHCPv6.AdvertiseAddress != "2001:db8:1234::1" {
		t.Fatalf("valid advertised addresses changed: v4=%q v6=%q", cfg.DHCPv4.AdvertiseAddress, cfg.DHCPv6.AdvertiseAddress)
	}
	cfg.DHCPv4.AdvertiseAddress = "::"
	cfg.DHCPv6.AdvertiseAddress = "0.0.0.0"
	cfg.Validate()
	if cfg.DHCPv4.AdvertiseAddress != "" || cfg.DHCPv6.AdvertiseAddress != "" {
		t.Fatalf("invalid advertised addresses were retained: v4=%q v6=%q", cfg.DHCPv4.AdvertiseAddress, cfg.DHCPv6.AdvertiseAddress)
	}
}
