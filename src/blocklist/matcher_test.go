package blocklist

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseIPSourceSkipsUnsafeAndMalformedEntries(t *testing.T) {
	result, err := Parse(strings.NewReader("# feed\n203.0.113.0/24 description\n10.2.0.0/16 private\n198.51.100.7 ; comment\nbad-address\n"), ParseOptions{
		Type:   TypeIP,
		Format: FormatPlain,
		TrustedRanges: []netip.Prefix{
			netip.MustParsePrefix("198.51.100.0/24"),
		},
	})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(result.Entries) != 1 || result.Entries[0].Prefix.String() != "203.0.113.0/24" {
		t.Fatalf("entries = %#v, want only the public /24", result.Entries)
	}
	if result.Skipped != 3 {
		t.Fatalf("skipped = %d, want 3", result.Skipped)
	}
	matcher := NewMatcher(result.Entries)
	if !matcher.MatchIP("203.0.113.9") || matcher.MatchIP("203.0.114.1") {
		t.Fatal("matcher did not honor the parsed CIDR boundary")
	}
}

func TestParseHostsFormatUsesAddressAndDropsUnsafeRanges(t *testing.T) {
	result, err := Parse(strings.NewReader("203.0.113.7 blocked.example alias.example # comment\n127.0.0.1 localhost\n"), ParseOptions{Type: TypeIP, Format: FormatHosts})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if len(result.Entries) != 1 || result.Entries[0].Prefix.String() != "203.0.113.7/32" || result.Skipped != 1 {
		t.Fatalf("result = %#v, want only the public host address", result)
	}
}

func TestParseRejectsAnEmptyUsableSource(t *testing.T) {
	if _, err := Parse(strings.NewReader("10.0.0.0/8\nnot-an-address\n"), ParseOptions{Type: TypeIP}); err == nil {
		t.Fatal("Parse() accepted a feed without a usable entry")
	}
}

func TestParseDomainIDNAWildcardAndPublicSuffix(t *testing.T) {
	result, err := Parse(strings.NewReader("BÜCHER.example.\n*.example.org\n*.com\n"), ParseOptions{Type: TypeDomain, Format: FormatAuto})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if result.Skipped != 1 || len(result.Entries) != 2 || result.Entries[0].Domain != "xn--bcher-kva.example" {
		t.Fatalf("result = %#v, want IDNA exact and registrable wildcard only", result)
	}
	matcher := NewMatcher(result.Entries)
	for _, test := range []struct {
		value string
		want  bool
	}{
		{"https://BÜCHER.example.:8443/path", true},
		{"sub.example.org", true},
		{"example.org", false},
		{"notexample.org", false},
		{"192.0.2.1", false},
		{"example.org:invalid", false},
	} {
		if got := matcher.MatchDomain(test.value); got != test.want {
			t.Errorf("MatchDomain(%q) = %v, want %v", test.value, got, test.want)
		}
	}
}

func TestParseRejectsDomainHostsFormat(t *testing.T) {
	if _, err := Parse(strings.NewReader("example.com\n"), ParseOptions{Type: TypeDomain, Format: FormatHosts}); err == nil {
		t.Fatal("Parse() accepted hosts format for a domain source")
	}
}
