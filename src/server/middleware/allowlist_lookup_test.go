package middleware

import (
	"testing"

	"github.com/webappsgo/redxt/src/config"
)

func TestAllowlistLookupMatchesMostSpecificPrefixAndReloads(t *testing.T) {
	lookup, err := NewAllowlistLookup([]config.AllowlistEntry{
		{CIDR: "10.0.0.0/8", Description: "Private range"},
		{CIDR: "10.2.3.0/24", Description: "Office"},
	})
	if err != nil {
		t.Fatalf("NewAllowlistLookup: %v", err)
	}
	if got := lookup.Match("10.2.3.4"); got == nil || got.Description != "Office" {
		t.Fatalf("most-specific match = %+v", got)
	}
	if err := lookup.Load([]config.AllowlistEntry{{CIDR: "192.0.2.0/24", Description: "Updated"}}); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if lookup.Contains("10.2.3.4") || !lookup.Contains("192.0.2.7") {
		t.Fatal("reloaded trie retained old entries or omitted the replacement")
	}
}
