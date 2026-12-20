package startup

import (
	"testing"

	"github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/health"
)

func TestDNSForwarderHealthStatusUsesCachedProbeState(t *testing.T) {
	forwarders := []dns.ForwarderHealth{
		{Name: "primary", Healthy: true, LastCheckUnixSeconds: 1},
		{Name: "secondary", Healthy: false, LastCheckUnixSeconds: 1},
	}
	for _, test := range []struct {
		name string
		want string
	}{
		{name: "primary", want: health.CheckOK},
		{name: "secondary", want: health.CheckError},
		{name: "missing", want: health.CheckError},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := dnsForwarderHealthStatus(forwarders, test.name); got != test.want {
				t.Fatalf("dnsForwarderHealthStatus(%q) = %q, want %q", test.name, got, test.want)
			}
		})
	}
	if got := dnsForwarderHealthStatus([]dns.ForwarderHealth{{Name: "primary", Healthy: true}}, "primary"); got != health.CheckError {
		t.Fatalf("unprobed primary status = %q, want error", got)
	}
}

func TestDNSForwarderHealthChecksRegisterOnlyConfiguredPair(t *testing.T) {
	unregisterDNSForwarderHealthChecks()
	t.Cleanup(unregisterDNSForwarderHealthChecks)
	server := &Server{}
	server.registerDNSForwarderHealthChecks(dns.NewIterativeResolver(nil,
		dns.UpstreamForwarder{Endpoint: "udp://192.0.2.1:53", Transport: "udp"},
		dns.UpstreamForwarder{Endpoint: "udp://192.0.2.2:53", Transport: "udp"},
	))
	checks := make(map[string]health.RegisteredCheck)
	for _, check := range health.RegisteredChecks() {
		checks[check.Key] = check
	}
	for _, key := range []string{"dns_forwarder_primary", "dns_forwarder_secondary"} {
		check, ok := checks[key]
		if !ok || check.Critical || check.Value != health.CheckError {
			t.Fatalf("registered %s = %+v, exists %t; want noncritical cached error before the first probe", key, check, ok)
		}
	}
	server.registerDNSForwarderHealthChecks(nil)
	for _, check := range health.RegisteredChecks() {
		if check.Key == "dns_forwarder_primary" || check.Key == "dns_forwarder_secondary" {
			t.Fatalf("disabled resolver left health check %q registered", check.Key)
		}
	}
}
