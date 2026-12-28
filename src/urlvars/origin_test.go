package urlvars

import (
	"net/http/httptest"
	"testing"
)

func TestIsOwnOriginUsesConfiguredAndSelfIdentities(t *testing.T) {
	t.Setenv("DOMAIN", "")
	resolver := New(Options{
		Listen: "0.0.0.0", Port: 8080, Hostname: "node.example.test",
		SkipPublicIPDetection: true,
	})

	request := httptest.NewRequest("GET", "http://attacker.example/", nil)
	request.Host = "attacker.example"
	request.RemoteAddr = "203.0.113.9:51000"
	if resolver.IsOwnOrigin("http://attacker.example:8080", request) {
		t.Fatal("IsOwnOrigin trusted an origin that matched only the untrusted request Host")
	}
	for _, origin := range []string{
		"http://node.example.test:8080",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
	} {
		if !resolver.IsOwnOrigin(origin, request) {
			t.Errorf("IsOwnOrigin(%q) = false, want local self identity", origin)
		}
	}
}

func TestIsOwnOriginRecognizesOverlayOriginsWithoutListenerPort(t *testing.T) {
	t.Setenv("DOMAIN", "")
	resolver := New(Options{
		Listen: "0.0.0.0", Port: 8080,
		OnionAddress: "hidden.onion", I2PAddress: "own.b32.i2p",
		SkipPublicIPDetection: true,
	})
	for _, origin := range []string{"http://hidden.onion", "http://own.b32.i2p"} {
		if !resolver.IsOwnOrigin(origin, nil) {
			t.Errorf("IsOwnOrigin(%q) = false, want overlay origin", origin)
		}
	}
}

func TestIsOwnOriginUsesConfiguredPublicAndDomainOrigins(t *testing.T) {
	t.Setenv("DOMAIN", "")
	resolver := New(Options{
		Listen: "0.0.0.0", Port: 8080, HTTPSPort: 8443, HTTPSServing: true,
		PublicOrigin: "https://public.example.com", Domain: "example.com,www.example.com",
		SkipPublicIPDetection: true,
	})
	for _, origin := range []string{
		"https://public.example.com",
		"http://example.com:8080",
		"https://example.com:8443",
		"http://www.example.com:8080",
	} {
		if !resolver.IsOwnOrigin(origin, nil) {
			t.Errorf("IsOwnOrigin(%q) = false, want configured origin", origin)
		}
	}
	if resolver.IsOwnOrigin("https://evil.example.com:8443", nil) {
		t.Fatal("IsOwnOrigin accepted an unconfigured hostname")
	}
}

func TestIsOwnOriginAcceptsForwardedOriginOnlyFromTrustedProxy(t *testing.T) {
	t.Setenv("DOMAIN", "")
	resolver := New(Options{Listen: "0.0.0.0", Port: 8080, SkipPublicIPDetection: true})
	request := httptest.NewRequest("GET", "http://internal/", nil)
	request.Host = "internal"
	request.RemoteAddr = "10.1.2.3:51000"
	request.Header.Set(HeaderForwardedHost, "proxy.example.com")
	request.Header.Set(HeaderForwardedProto, "https")
	if !resolver.IsOwnOrigin("https://proxy.example.com", request) {
		t.Fatal("IsOwnOrigin rejected the origin reported by a trusted proxy")
	}
	request.RemoteAddr = "203.0.113.9:51000"
	if resolver.IsOwnOrigin("https://proxy.example.com", request) {
		t.Fatal("IsOwnOrigin trusted forwarded origin from an untrusted peer")
	}
}

func TestIsOwnOriginUsesRestoredProxySchemeForLearnedHosts(t *testing.T) {
	t.Setenv("DOMAIN", "")
	resolver := New(Options{
		Listen: "0.0.0.0", Port: 8080, SkipPublicIPDetection: true,
	})
	resolver.SetLearnedOrigins([]LearnedOrigin{
		{Host: "proxy.example.com", Scheme: "http"},
		{Host: "secure.example.com", Scheme: "https"},
	})
	if !resolver.IsOwnOrigin("http://proxy.example.com", nil) {
		t.Fatal("IsOwnOrigin rejected a persisted trusted-proxy origin")
	}
	if resolver.IsOwnOrigin("https://proxy.example.com", nil) {
		t.Fatal("IsOwnOrigin accepted a scheme different from the persisted proxy scheme")
	}
	if !resolver.IsOwnOrigin("https://secure.example.com", nil) || resolver.IsOwnOrigin("http://secure.example.com", nil) {
		t.Fatal("IsOwnOrigin did not preserve the second host's independent persisted scheme")
	}
}
