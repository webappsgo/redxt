package config

import "testing"

func TestDefaultDNSForwarderPair(t *testing.T) {
	pair := DefaultConfig().DNS.Forwarders
	if pair.Primary.Profile != "cloudflare-standard" || pair.Primary.Transport != "udp" {
		t.Fatalf("default primary = %+v", pair.Primary)
	}
	if pair.Secondary.Profile != "google" || pair.Secondary.Transport != "udp" {
		t.Fatalf("default secondary = %+v", pair.Secondary)
	}
	if _, err := validateDNSForwarderPair(pair, pair); err != nil {
		t.Fatalf("default pair rejected: %v", err)
	}
}

func TestResolveDNSForwarderEndpoint(t *testing.T) {
	tests := []struct {
		name      string
		forwarder DNSForwarder
		want      string
		wantError bool
	}{
		{name: "catalog DoH", forwarder: DNSForwarder{Profile: "cloudflare-standard", Transport: "https"}, want: "https://cloudflare-dns.com/dns-query"},
		{name: "custom local endpoint", forwarder: DNSForwarder{Profile: "custom", Transport: "udp", Endpoint: "udp://192.168.4.53:5353"}, want: "udp://192.168.4.53:5353"},
		{name: "custom DNSCrypt stamp", forwarder: DNSForwarder{Profile: "custom", Transport: "dnscrypt", Endpoint: "sdns://AQcAAAAAAAAADTEyNy4wLjAuMTo0NDMg8R3bzEgX5UOEX93Uy4gYSbZCJvPeOXYlZp2HuRm8T7AbMi5kbnNjcnlwdC1jZXJ0LmV4YW1wbGUub3Jn"}, want: "sdns://AQcAAAAAAAAADTEyNy4wLjAuMTo0NDMg8R3bzEgX5UOEX93Uy4gYSbZCJvPeOXYlZp2HuRm8T7AbMi5kbnNjcnlwdC1jZXJ0LmV4YW1wbGUub3Jn"},
		{name: "custom DNSCrypt rejects DoH stamp", forwarder: DNSForwarder{Profile: "custom", Transport: "dnscrypt", Endpoint: "sdns://AgMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20"}, wantError: true},
		{name: "unsupported catalog transport", forwarder: DNSForwarder{Profile: "opendns-standard", Transport: "https"}, wantError: true},
		{name: "custom scheme mismatch", forwarder: DNSForwarder{Profile: "custom", Transport: "tls", Endpoint: "udp://192.168.4.53:53"}, wantError: true},
		{name: "custom credentials", forwarder: DNSForwarder{Profile: "custom", Transport: "https", Endpoint: "https://user:password@dns.example/dns-query"}, wantError: true}, // trufflehog:ignore
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ResolveDNSForwarderEndpoint(test.forwarder)
			if (err != nil) != test.wantError {
				t.Fatalf("ResolveDNSForwarderEndpoint() error = %v, wantError %t", err, test.wantError)
			}
			if err == nil && got != test.want {
				t.Fatalf("endpoint = %q, want %q", got, test.want)
			}
		})
	}
}

func TestValidateDNSForwarderPairRequiresDifferentProfiles(t *testing.T) {
	defaults := DefaultConfig().DNS.Forwarders
	sameProfile := DNSForwarderPair{
		Primary:   DNSForwarder{Profile: "cloudflare-standard", Transport: "udp"},
		Secondary: DNSForwarder{Profile: "cloudflare-standard", Transport: "tls"},
	}
	got, err := validateDNSForwarderPair(sameProfile, defaults)
	if err == nil || got != defaults {
		t.Fatalf("same-profile pair = %+v, %v; want defaults and validation error", got, err)
	}
}

func TestDNSForwarderProfilesAreDefensivelyCopied(t *testing.T) {
	profiles := DNSForwarderProfiles()
	profiles[0].Transports["udp"] = "udp://127.0.0.1:53"
	for _, profile := range DNSForwarderProfiles() {
		if profile.ID == "cloudflare-standard" && profile.Transports["udp"] != "udp://1.1.1.1:53" {
			t.Fatalf("catalog was modified through returned profile: %+v", profile)
		}
	}
}
