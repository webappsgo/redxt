package dns

import "testing"

func TestAnalyzeBINDUpdatePolicyPreservesExactNameAndTypeGrants(t *testing.T) {
	configuration := `
key "dhcp-key" { algorithm hmac-sha256; secret "c2VjcmV0"; };
zone "example.test." {
  type primary;
  update-policy {
    grant "dhcp-key" name "dhcp.example.test." A AAAA;
    grant "dhcp-key" name @ ANY;
  };
};
`
	report, err := AnalyzeBINDConfig([]byte(configuration))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig: %v", err)
	}
	if len(report.Zones) != 1 {
		t.Fatalf("zones = %d, want 1", len(report.Zones))
	}
	zone := report.Zones[0]
	if !zone.HasUpdatePolicy || zone.HasUnsupportedDirective || len(zone.UpdatePolicyGrants) != 2 {
		t.Fatalf("update policy = %+v", zone)
	}
	first := zone.UpdatePolicyGrants[0]
	if first.KeyName != "dhcp-key" || first.Name != "dhcp.example.test." || len(first.Types) != 2 || first.Types[0] != "A" || first.Types[1] != "AAAA" {
		t.Fatalf("scoped grant = %+v", first)
	}
	if got := zone.UpdatePolicyGrants[1]; got.Name != "example.test." || len(got.Types) != 0 {
		t.Fatalf("apex ANY grant = %+v", got)
	}
	if reportContainsDirective(report.Unmapped, "update-policy") || reportContainsDirective(report.Unmapped, "zone.key-reference") {
		t.Fatalf("supported update policy reported unmapped: %+v", report.Unmapped)
	}
}

func TestAnalyzeBINDUpdatePolicyLeavesUnsupportedRulesUnmapped(t *testing.T) {
	report, err := AnalyzeBINDConfig([]byte(`zone "example.test." { type primary; update-policy { deny "dhcp-key" name "dhcp.example.test." A; }; };`))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig: %v", err)
	}
	if len(report.Zones) != 1 || !report.Zones[0].HasUnsupportedDirective || !reportContainsDirective(report.Unmapped, "update-policy") {
		t.Fatalf("unsupported update-policy was not retained for review: %+v", report)
	}
}
