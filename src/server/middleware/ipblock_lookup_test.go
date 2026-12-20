package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIPBlockLookupMatchesPrefixesAndExpiresEntries(t *testing.T) {
	expires := time.Now().UTC().Add(-time.Minute)
	lookup, err := NewIPBlockLookup([]IPBlockEntry{
		{CIDR: "192.0.2.0/24"},
		{CIDR: "198.51.100.7/32", ExpiresAt: &expires},
	})
	if err != nil {
		t.Fatalf("NewIPBlockLookup: %v", err)
	}
	if !lookup.Contains("192.0.2.19") || lookup.Contains("198.51.100.7") || lookup.Contains("203.0.113.1") {
		t.Fatal("persistent block matching or expiry is incorrect")
	}
	if err := lookup.Load([]IPBlockEntry{{CIDR: "2001:db8::/32"}}); err != nil {
		t.Fatalf("Load replacement: %v", err)
	}
	if lookup.Contains("192.0.2.19") || !lookup.Contains("2001:db8::1") {
		t.Fatal("loading a replacement did not atomically replace the matcher")
	}
}

func TestPersistentIPBlockRunsEvenWhenBlocklistSourcesAreDisabled(t *testing.T) {
	lookup, err := NewIPBlockLookup([]IPBlockEntry{{CIDR: "203.0.113.8/32"}})
	if err != nil {
		t.Fatal(err)
	}
	options := BlocklistOptions{PersistentIPBlocked: lookup.Contains, ClientIP: func(*http.Request) string { return "203.0.113.8" }}
	response := httptest.NewRecorder()
	Blocklist(options)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusForbidden {
		t.Fatalf("manually blocked request status = %d, want 403", response.Code)
	}
}
