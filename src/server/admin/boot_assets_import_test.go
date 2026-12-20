package admin

import (
	"context"
	"net"
	"testing"
)

func TestBootAssetImportRejectsUnsafeDestinations(t *testing.T) {
	for _, rawURL := range []string{
		"file:///etc/passwd",
		"http://user:pass@example.com/image.iso",
		"https://example.com:8443/image.iso",
		"https://example.com/image.iso#fragment",
		"http://127.0.0.1/image.iso",
		"http://[::1]/image.iso",
	} {
		if response, _, err := openBootAssetImport(context.Background(), rawURL, 1024); err == nil {
			if response != nil {
				_ = response.Body.Close()
			}
			t.Errorf("openBootAssetImport accepted %q", rawURL)
		}
	}
}

func TestPublicBootAssetIPRejectsSpecialRanges(t *testing.T) {
	for _, raw := range []string{"10.0.0.1", "100.64.0.1", "192.0.2.1", "198.18.0.1", "2001:db8::1", "::1"} {
		if isPublicBootAssetIP(net.ParseIP(raw)) {
			t.Errorf("isPublicBootAssetIP accepted %s", raw)
		}
	}
	if !isPublicBootAssetIP(net.ParseIP("1.1.1.1")) {
		t.Fatal("isPublicBootAssetIP rejected a public unicast address")
	}
}
