package config

import (
	"os"
	"testing"
)

func TestDNSRecursionDefaultsPrivateAndSupportsExplicitPublicOptIn(t *testing.T) {
	defaults := DefaultConfig().DNS.Recursion
	if defaults.AllowAny || len(defaults.AllowedCIDRs) != 0 {
		t.Fatalf("default recursion policy = %+v, want private defaults and no public opt-in", defaults)
	}
	if err := ValidateDNSRecursionCIDRs([]string{"10.40.0.0/16", "2001:db8:1234::/48"}); err != nil {
		t.Fatalf("valid recursion CIDRs rejected: %v", err)
	}
	if err := ValidateDNSRecursionCIDRs([]string{"10.40.1.0/16"}); err == nil {
		t.Fatal("non-canonical recursion CIDR was accepted")
	}
	if err := ValidateDNSRecursionCIDRs([]string{"10.40.0.0/16", "10.40.0.0/16"}); err == nil {
		t.Fatal("duplicate recursion CIDRs were accepted")
	}

	paths := testPaths(t)
	contents := "dns:\n  recursion:\n    allowed_cidrs:\n      - 10.40.0.0/16\n    allow_any: true\n"
	if err := os.WriteFile(paths.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(paths)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if !cfg.DNS.Recursion.AllowAny || len(cfg.DNS.Recursion.AllowedCIDRs) != 1 || cfg.DNS.Recursion.AllowedCIDRs[0] != "10.40.0.0/16" {
		t.Fatalf("configured recursion policy = %+v", cfg.DNS.Recursion)
	}
}

func TestDNSRecursionInvalidCIDRUsesPrivateDefaults(t *testing.T) {
	paths := testPaths(t)
	contents := "dns:\n  recursion:\n    allowed_cidrs:\n      - 10.40.1.0/16\n"
	if err := os.WriteFile(paths.ConfigFile, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(paths)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if len(cfg.DNS.Recursion.AllowedCIDRs) != 0 {
		t.Fatalf("invalid CIDR did not fall back to built-in defaults: %v", cfg.DNS.Recursion.AllowedCIDRs)
	}
	if !hasWarning(cfg.Warnings(), paths.ConfigFile, "dns.recursion.allowed_cidrs") {
		t.Fatalf("invalid CIDR warning missing: %v", cfg.Warnings())
	}
}
