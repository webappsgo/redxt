package store

import (
	"strings"
	"testing"
	"time"
)

func TestZoneVersionSerialPoliciesUseRFC1982(t *testing.T) {
	at := time.Date(2026, time.December, 4, 12, 30, 0, 0, time.FixedZone("offset", -5*60*60))
	tests := []struct {
		name    string
		current uint32
		policy  string
		want    uint32
	}{
		{name: "date candidate", current: 2026120300, policy: "date", want: 2026120400},
		{name: "date not newer", current: 2026120400, policy: "date", want: 2026120401},
		{name: "unix candidate", current: 1, policy: "unixtime", want: uint32(at.UTC().Unix())},
		{name: "increment", current: 17, policy: "increment", want: 18},
		{name: "wrap", current: ^uint32(0), policy: "increment", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nextZoneSerial(tt.current, tt.policy, at); got != tt.want {
				t.Fatalf("nextZoneSerial(%d, %q) = %d, want %d", tt.current, tt.policy, got, tt.want)
			}
		})
	}
}

func TestUnifiedZoneDiffIsDeterministicAndMarksInitialLinesAdded(t *testing.T) {
	initial := unifiedZoneDiff("", "$ORIGIN example.test.\n$TTL 300\n")
	if !strings.Contains(initial, "+$ORIGIN example.test.") || !strings.Contains(initial, "+$TTL 300") {
		t.Fatalf("initial diff does not mark all lines added: %q", initial)
	}
	first := unifiedZoneDiff("a\nb\n", "a\nc\n")
	second := unifiedZoneDiff("a\nb\n", "a\nc\n")
	if first != second || !strings.Contains(first, "-b") || !strings.Contains(first, "+c") {
		t.Fatalf("diff is not deterministic or does not describe the change: %q, %q", first, second)
	}
}
