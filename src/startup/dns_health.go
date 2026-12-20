package startup

import (
	"github.com/webappsgo/redxt/src/dns"
	"github.com/webappsgo/redxt/src/health"
)

var dnsForwarderHealthChecks = []struct {
	key  string
	name string
}{
	{key: "dns_forwarder_primary", name: "primary"},
	{key: "dns_forwarder_secondary", name: "secondary"},
}

func unregisterDNSForwarderHealthChecks() {
	for _, check := range dnsForwarderHealthChecks {
		health.Unregister(check.key)
	}
}

func (s *Server) registerDNSForwarderHealthChecks(resolver *dns.IterativeResolver) {
	unregisterDNSForwarderHealthChecks()
	if resolver == nil || len(resolver.ForwarderHealth()) < len(dnsForwarderHealthChecks) {
		return
	}
	for _, check := range dnsForwarderHealthChecks {
		name := check.name
		if err := health.Register(check.key, false, func() string {
			return dnsForwarderHealthStatus(resolver.ForwarderHealth(), name)
		}); err != nil && s.Log != nil {
			s.Log.Warnf("Registering DNS forwarder health check: %v", err)
		}
	}
}

func dnsForwarderHealthStatus(forwarders []dns.ForwarderHealth, name string) string {
	for _, forwarder := range forwarders {
		if forwarder.Name == name {
			if forwarder.LastCheckUnixSeconds > 0 && forwarder.Healthy {
				return health.CheckOK
			}
			return health.CheckError
		}
	}
	return health.CheckError
}
