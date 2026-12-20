package metrics

// SetDNSForwarderHealth publishes one configured DNS upstream's latest
// health snapshot. Labels are restricted to the fixed role and transport.
func (r *Registry) SetDNSForwarderHealth(forwarder, transport string, healthy, active bool,
	latencySeconds, lastCheckUnixSeconds float64) {
	labels := map[string]string{"forwarder": forwarder, "transport": transport}
	healthyValue := 0.0
	if healthy {
		healthyValue = 1
	}
	activeValue := 0.0
	if active {
		activeValue = 1
	}
	r.Gauge("dns_forwarder_healthy", "Whether the latest DNS forwarder query or probe succeeded; zero also means not yet checked.", labels, healthyValue)
	r.Gauge("dns_forwarder_active", "Whether this DNS forwarder is currently selected for recursive queries.", labels, activeValue)
	r.Gauge("dns_forwarder_probe_latency_seconds", "Latency of the latest successful DNS forwarder query or probe in seconds.", labels, latencySeconds)
	r.Gauge("dns_forwarder_last_check_timestamp_seconds", "Unix timestamp of the latest DNS forwarder query or probe.", labels, lastCheckUnixSeconds)
}
