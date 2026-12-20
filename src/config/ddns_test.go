package config

import "testing"

func TestDDNSProviderConfigurationNormalizesZonesAndQuota(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Server.Features.DDNS.ParentZones = []string{
		" DNS.Example.Test. ", "DNS.Example.Test", "bücher.example", "bad zone.test", "192.0.2.1",
	}
	cfg.Server.Features.DDNS.MaxHostsPerUser = -1

	if !cfg.Validate() {
		t.Fatal("Validate reported no normalized configuration changes")
	}
	want := []string{"dns.example.test", "xn--bcher-kva.example"}
	got := cfg.Server.Features.DDNS.ParentZones
	if len(got) != len(want) {
		t.Fatalf("parent zones = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parent zones = %#v, want %#v", got, want)
		}
	}
	if cfg.Server.Features.DDNS.MaxHostsPerUser != 0 {
		t.Fatalf("max_hosts_per_user = %d, want zero/unlimited after invalid value", cfg.Server.Features.DDNS.MaxHostsPerUser)
	}
	if len(cfg.warnings) < 2 {
		t.Fatalf("warnings = %#v, want warnings for invalid quota and parent zones", cfg.warnings)
	}
}

func TestDDNSProviderDefaultHasNoParentZonesAndUnlimitedQuota(t *testing.T) {
	provider := DefaultConfig().Server.Features.DDNS
	if len(provider.ParentZones) != 0 || provider.MaxHostsPerUser != 0 {
		t.Fatalf("DDNS defaults = %#v, want no parent zones and unlimited quota", provider)
	}
}
