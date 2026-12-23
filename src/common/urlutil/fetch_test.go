package urlutil

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

func TestValidateImageURL(t *testing.T) {
	uppercaseScheme, err := url.Parse("HTTPS://images.example/logo.png")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateImageURL(uppercaseScheme); err != nil {
		t.Fatalf("validateImageURL with case-insensitive scheme: %v", err)
	}
	for _, raw := range []string{
		"http://images.example/logo.png",
		"https://user:pass@images.example/logo.png", // trufflehog:ignore
		"https://localhost/logo.png",
		"https://assets.local/logo.png",
		"https://127.0.0.1/logo.png",
		"https://[::1]/logo.png",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateImageURL(u); err == nil {
			t.Errorf("validateImageURL(%q) succeeded", raw)
		}
	}
}

func TestPublicHTTPSClientRejectsRestrictedDestination(t *testing.T) {
	client := NewPublicHTTPSClient(time.Second)
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("NewPublicHTTPSClient did not use an HTTP transport")
	}
	if _, err := transport.DialContext(context.Background(), "tcp", "127.0.0.1:443"); err == nil {
		t.Fatal("public HTTPS client accepted a loopback destination")
	}
}

func TestPublicIPRejectsRestrictedRanges(t *testing.T) {
	for _, raw := range []string{"10.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.0.1", "198.18.0.1", "2001:db8::1", "::1"} {
		if publicIP(netip.MustParseAddr(raw)) {
			t.Errorf("publicIP(%q) = true", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !publicIP(netip.MustParseAddr(raw)) {
			t.Errorf("publicIP(%q) = false", raw)
		}
	}
}

func TestImagePayloadMatchesDeclaredType(t *testing.T) {
	if !imagePayloadMatches("image/png", []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatal("recognized PNG signature was rejected")
	}
	if imagePayloadMatches("image/png", []byte("<svg></svg>")) {
		t.Fatal("SVG payload was accepted as PNG")
	}
	if !imagePayloadMatches("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0"/></svg>`)) {
		t.Fatal("safe static SVG was rejected")
	}
	for _, unsafe := range []string{
		`<svg><script>alert(1)</script></svg>`,
		`<svg><path onload="alert(1)"/></svg>`,
		`<svg><use href="https://outside.example/icon.svg#x"/></svg>`,
		`<svg><foreignObject/></svg>`,
	} {
		if imagePayloadMatches("image/svg+xml", []byte(unsafe)) {
			t.Errorf("unsafe SVG payload was accepted: %s", unsafe)
		}
	}
}
