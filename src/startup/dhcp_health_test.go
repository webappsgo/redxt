package startup

import (
	"context"
	"net"
	"testing"

	"github.com/webappsgo/redxt/src/config"
	"github.com/webappsgo/redxt/src/database"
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

func TestUnavailableDHCPv6ListenerOnlyDegradesItsHealthCheck(t *testing.T) {
	health.Unregister(dhcpv4HealthCheckKey)
	health.Unregister(dhcpv6HealthCheckKey)
	t.Cleanup(func() {
		health.Unregister(dhcpv4HealthCheckKey)
		health.Unregister(dhcpv6HealthCheckKey)
	})

	occupied, err := net.ListenPacket("udp6", "[::]:0")
	if err != nil {
		t.Skipf("bind IPv6 socket for unavailable-listener regression: %v", err)
	}
	defer func() { _ = occupied.Close() }()
	port := occupied.LocalAddr().(*net.UDPAddr).Port

	dir := t.TempDir()
	serverDB, err := database.OpenServer(config.Database{Type: database.DriverSQLite}, dir)
	if err != nil {
		t.Fatalf("open server database: %v", err)
	}
	defer func() { _ = serverDB.Close() }()
	usersDB, err := database.Open(config.Database{Type: database.DriverSQLite}, dir, database.UsersDBFile, "users")
	if err != nil {
		t.Fatalf("open users database: %v", err)
	}
	defer func() { _ = usersDB.Close() }()

	cfg := config.DefaultConfig()
	cfg.DHCPv4.Enabled = false
	cfg.DHCPv6.Enabled = true
	cfg.DHCPv6.Port = port
	server := &Server{Config: cfg, ServerDB: serverDB, UsersDB: usersDB}
	if err := server.startDHCP(context.Background()); err != nil {
		t.Fatalf("start server with unavailable optional DHCPv6 listener: %v", err)
	}
	if server.DHCPv6 != nil {
		if err := server.DHCPv6.Shutdown(); err != nil {
			t.Fatalf("shutdown unexpectedly started DHCPv6 listener: %v", err)
		}
		t.Fatal("DHCPv6 listener started on an occupied port")
	}
	assertDHCPHealthCheck(t, dhcpv6HealthCheckKey, health.CheckError)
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
