package startup

import (
	"context"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/health"
)

func TestDHCPHealthChecksTrackConfiguredListeners(t *testing.T) {
	for _, key := range []string{dhcpv4HealthCheckKey, dhcpv6HealthCheckKey} {
		health.Unregister(key)
	}
	t.Cleanup(func() {
		for _, key := range []string{dhcpv4HealthCheckKey, dhcpv6HealthCheckKey} {
			health.Unregister(key)
		}
	})

	cfg := &config.Config{}
	cfg.DHCPv4.Enabled = true
	cfg.DHCPv6.Enabled = true
	server := &Server{Config: cfg}
	if err := server.startDHCP(context.Background()); err != nil {
		t.Fatalf("start DHCP without databases: %v", err)
	}
	health.RefreshRegistered()
	assertDHCPHealthCheck(t, dhcpv4HealthCheckKey, health.CheckError)
	assertDHCPHealthCheck(t, dhcpv6HealthCheckKey, health.CheckError)

	server.dhcpv4HealthReady.Store(true)
	server.dhcpv6HealthReady.Store(true)
	health.RefreshRegistered()
	assertDHCPHealthCheck(t, dhcpv4HealthCheckKey, health.CheckOK)
	assertDHCPHealthCheck(t, dhcpv6HealthCheckKey, health.CheckOK)

	if err := server.stopDHCP(); err != nil {
		t.Fatalf("stop DHCP: %v", err)
	}
	health.RefreshRegistered()
	assertDHCPHealthCheck(t, dhcpv4HealthCheckKey, health.CheckError)
	assertDHCPHealthCheck(t, dhcpv6HealthCheckKey, health.CheckError)

	cfg.DHCPv4.Enabled = false
	cfg.DHCPv6.Enabled = false
	server.registerDHCPHealthChecks()
	if _, exists := dhcpHealthCheckValue(dhcpv4HealthCheckKey); exists {
		t.Fatal("DHCPv4 check remained registered after the listener was disabled")
	}
	if _, exists := dhcpHealthCheckValue(dhcpv6HealthCheckKey); exists {
		t.Fatal("DHCPv6 check remained registered after the listener was disabled")
	}
}

func assertDHCPHealthCheck(t *testing.T, key, want string) {
	t.Helper()
	check, exists := dhcpHealthCheckValue(key)
	if !exists || check.Value != want || check.Critical {
		t.Fatalf("health check %q = %+v, exists %t; want noncritical %q", key, check, exists, want)
	}
}

func dhcpHealthCheckValue(key string) (health.RegisteredCheck, bool) {
	for _, check := range health.RegisteredChecks() {
		if check.Key == key {
			return check, true
		}
	}
	return health.RegisteredCheck{}, false
}
