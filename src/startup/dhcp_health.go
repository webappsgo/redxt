package startup

import (
	"github.com/webappsgo/redxt/src/health"
)

const (
	dhcpv4HealthCheckKey = "dhcpv4_listener"
	dhcpv6HealthCheckKey = "dhcpv6_listener"
)

func (s *Server) registerDHCPHealthChecks() {
	if s.Config == nil || !s.Config.DHCPv4.Enabled {
		s.dhcpv4HealthReady.Store(false)
		health.Unregister(dhcpv4HealthCheckKey)
	} else {
		s.dhcpv4HealthReady.Store(s.DHCPv4 != nil)
		health.Unregister(dhcpv4HealthCheckKey)
		if err := health.Register(dhcpv4HealthCheckKey, false, func() string {
			return health.Check(s.dhcpv4HealthReady.Load())
		}); err != nil && s.Log != nil {
			s.Log.Warnf("Registering DHCPv4 health check: %v", err)
		}
	}
	if s.Config == nil || !s.Config.DHCPv6.Enabled {
		s.dhcpv6HealthReady.Store(false)
		health.Unregister(dhcpv6HealthCheckKey)
	} else {
		s.dhcpv6HealthReady.Store(s.DHCPv6 != nil)
		health.Unregister(dhcpv6HealthCheckKey)
		if err := health.Register(dhcpv6HealthCheckKey, false, func() string {
			return health.Check(s.dhcpv6HealthReady.Load())
		}); err != nil && s.Log != nil {
			s.Log.Warnf("Registering DHCPv6 health check: %v", err)
		}
	}
}
