package metrics

import (
	"strings"
	"testing"
)

func TestSetDNSForwarderHealth(t *testing.T) {
	registry := New("redxt")
	registry.SetDNSForwarderHealth("primary", "dnscrypt", true, false, 0.125, 1730000000)
	registry.SetDNSForwarderHealth("secondary", "https", false, true, 0, 1730000030)

	text := registry.WriteText()
	for _, expected := range []string{
		`redxt_dns_forwarder_healthy{forwarder="primary",transport="dnscrypt"} 1`,
		`redxt_dns_forwarder_active{forwarder="primary",transport="dnscrypt"} 0`,
		`redxt_dns_forwarder_probe_latency_seconds{forwarder="primary",transport="dnscrypt"} 0.125`,
		`redxt_dns_forwarder_last_check_timestamp_seconds{forwarder="secondary",transport="https"} 1.73000003e+09`,
		`redxt_dns_forwarder_healthy{forwarder="secondary",transport="https"} 0`,
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("Prometheus exposition missing %q:\n%s", expected, text)
		}
	}
}
