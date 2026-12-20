package config

import (
	"regexp"
	"strings"
	"testing"
)

func TestDefaultClusterNodeIDUsesHostnameLabel(t *testing.T) {
	got, err := DefaultClusterNodeID("API-1.Example.com")
	if err != nil || got != "api-1" {
		t.Fatalf("DefaultClusterNodeID() = %q, %v; want api-1", got, err)
	}
}

func TestDefaultClusterNodeIDFallsBackToEightHexCharacters(t *testing.T) {
	pattern := regexp.MustCompile(`^node-[0-9a-f]{8}$`)
	for _, hostname := range []string{"", "bad_label.example.com", strings.Repeat("a", 64) + ".example.com"} {
		got, err := DefaultClusterNodeID(hostname)
		if err != nil || !pattern.MatchString(got) {
			t.Fatalf("DefaultClusterNodeID(%q) = %q, %v", hostname, got, err)
		}
	}
}
