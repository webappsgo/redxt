package dns

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAnalyzeBINDConfigReportsRolesPoliciesAndUnmappedDirectives(t *testing.T) {
	configuration := `
// Server configuration
acl "internal" { 192.168.2.0/24; 2001:db8:2::/64; };
key "update-key" { algorithm hmac-sha256; secret "secret-value"; };
options { recursion no; allow-query { internal; }; };
zone "primary.example.test" {
  type master;
  file "db/primary.example.test";
  allow-update { key "update-key"; };
  allow-transfer { 192.0.2.53; };
  allow-query { any; };
  also-notify { 192.0.2.53; };
  notify no;
};
zone "secondary.example.test" {
  type slave;
  masters { 192.0.2.53 key "transfer-key"; };
  allow-update-forwarding { key "forward-key"; };
  file "slaves/secondary.example.test";
};
include "private.keys";
logging { category security { null; }; };
controls { inet 127.0.0.1 port 953 allow { localhost; } keys { "rndc-key"; }; };
`

	report, err := AnalyzeBINDConfig([]byte(configuration))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig() error = %v", err)
	}
	if len(report.Zones) != 2 || report.Zones[0].Kind != "primary" || report.Zones[1].Kind != "secondary" {
		t.Fatalf("zone roles = %#v", report.Zones)
	}
	if len(report.PermissiveSettings) != 0 {
		t.Fatalf("non-permissive options were classified as permissive: %v", report.PermissiveSettings)
	}
	if report.Zones[0].Name != "primary.example.test" || report.Zones[0].File != "db/primary.example.test" ||
		!report.Zones[0].HasUnsupportedDirective ||
		len(report.Zones[0].UpdateRules) != 1 || report.Zones[0].UpdateRules[0] != `key "update-key"` ||
		len(report.Zones[0].UpdateKeyNames) != 1 || report.Zones[0].UpdateKeyNames[0] != "update-key" ||
		len(report.Zones[0].TransferRules) != 1 || report.Zones[0].TransferRules[0] != "192.0.2.53" ||
		len(report.Zones[0].TransferNetworks) != 1 || report.Zones[0].TransferNetworks[0] != "192.0.2.53/32" {
		t.Fatalf("primary migration data = %+v", report.Zones[0])
	}
	if len(report.Zones[1].Primaries) != 1 || report.Zones[1].Primaries[0] != "192.0.2.53" ||
		len(report.Zones[1].PrimaryKeyNames) != 1 || report.Zones[1].PrimaryKeyNames[0] != "transfer-key" ||
		len(report.Zones[1].UpdateForwardingRules) != 1 || report.Zones[1].UpdateForwardingRules[0] != `key "forward-key"` ||
		len(report.Zones[1].UpdateForwardingKeyNames) != 1 || report.Zones[1].UpdateForwardingKeyNames[0] != "forward-key" {
		t.Fatalf("secondary masters = %#v", report.Zones[1].Primaries)
	}
	if len(report.Keys) != 1 || report.Keys[0].Name != "update-key" || report.Keys[0].Algorithm != "hmac-sha256" || !report.Keys[0].CredentialPresent {
		t.Fatalf("key metadata = %#v", report.Keys)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal migration report: %v", err)
	}
	if strings.Contains(string(encoded), "secret-value") {
		t.Fatal("migration report exposed a TSIG secret")
	}
	for _, directive := range []string{"include", "logging", "controls", "allow-update", "notify", "zone.key-reference"} {
		if !reportContainsDirective(report.Unmapped, directive) {
			t.Errorf("migration report omitted unmapped directive %q: %#v", directive, report.Unmapped)
		}
	}
	for directive, reason := range map[string]string{
		"allow-update": "zone-wide key update grants are recreated by apply",
		"notify":       "notify behavior requires explicit review and is not recreated by migration",
	} {
		if got := reportFindingReason(report.Unmapped, directive); !strings.Contains(got, reason) {
			t.Errorf("finding reason for %q = %q, want it to contain %q", directive, got, reason)
		}
	}
}

func TestAnalyzeBINDConfigFlagsPermissiveGlobalOptionsForReview(t *testing.T) {
	tests := []struct {
		name          string
		configuration string
		want          string
	}{
		{name: "enabled recursion", configuration: `options { recursion yes; };`, want: "options.recursion"},
		{name: "open recursion ACL", configuration: `acl "open" { any; }; options { allow-recursion { open; }; };`, want: "options.allow-recursion"},
		{name: "open cache ACL", configuration: `options { allow-query-cache { 0.0.0.0/0; }; };`, want: "options.allow-query-cache"},
		{name: "open transfer ACL", configuration: `options { allow-transfer { ::/0; }; };`, want: "options.allow-transfer"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report, err := AnalyzeBINDConfig([]byte(test.configuration))
			if err != nil {
				t.Fatalf("AnalyzeBINDConfig: %v", err)
			}
			if len(report.PermissiveSettings) != 1 || report.PermissiveSettings[0] != test.want {
				t.Fatalf("permissive settings = %v, want [%s]", report.PermissiveSettings, test.want)
			}
			if got := reportFindingReason(report.Unmapped, test.want); !strings.Contains(got, "never applied automatically") {
				t.Fatalf("permissive setting finding = %q, want an explicit no-auto-apply notice", got)
			}
		})
	}
}

func TestAnalyzeBINDConfigDoesNotFlagRestrictedRecursionACL(t *testing.T) {
	report, err := AnalyzeBINDConfig([]byte(`acl "internal" { 192.168.2.0/24; }; options { recursion yes; allow-recursion { internal; }; };`))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig: %v", err)
	}
	if len(report.PermissiveSettings) != 1 || report.PermissiveSettings[0] != "options.recursion" {
		t.Fatalf("restricted recursion policy was misclassified: %v", report.PermissiveSettings)
	}
}

func TestAnalyzeBINDConfigCapturesTransferKeyReferences(t *testing.T) {
	report, err := AnalyzeBINDConfig([]byte(`zone "example.test" {
  type master;
  allow-transfer { key "xfr.example.test"; };
};`))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig: %v", err)
	}
	if len(report.Zones) != 1 || len(report.Zones[0].TransferKeyNames) != 1 || report.Zones[0].TransferKeyNames[0] != "xfr.example.test" {
		t.Fatalf("transfer key references = %#v", report.Zones)
	}
}

func TestAnalyzeBINDConfigCapturesUniformAlsoNotifyKey(t *testing.T) {
	configuration := `key "notify-key" { algorithm hmac-sha256; secret "c2VjcmV0"; };
zone "example.test" {
  type primary;
  also-notify { 192.0.2.53 key "notify-key"; 192.0.2.54 key "notify-key"; };
};`
	report, err := AnalyzeBINDConfig([]byte(configuration))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig: %v", err)
	}
	if len(report.Zones) != 1 || strings.Join(report.Zones[0].AlsoNotify, ",") != "192.0.2.53,192.0.2.54" ||
		strings.Join(report.Zones[0].AlsoNotifyKeyNames, ",") != "notify-key,notify-key" || report.Zones[0].HasUnsupportedDirective {
		t.Fatalf("also-notify migration fields = %+v", report.Zones)
	}
	if reportContainsDirective(report.Unmapped, "also-notify") {
		t.Fatalf("uniform also-notify key was reported unmapped: %+v", report.Unmapped)
	}
}

func TestAnalyzeBINDConfigRejectsMixedAlsoNotifyKeys(t *testing.T) {
	configuration := `zone "example.test" {
  type primary;
  also-notify { 192.0.2.53 key "notify-key"; 192.0.2.54; };
};`
	report, err := AnalyzeBINDConfig([]byte(configuration))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig: %v", err)
	}
	if len(report.Zones) != 1 || !report.Zones[0].HasUnsupportedDirective ||
		!reportContainsDirective(report.Unmapped, "also-notify") {
		t.Fatalf("mixed also-notify keys were not reported for review: %+v", report)
	}
}

func TestAnalyzeBINDConfigMapsAddressBasedTransferACLs(t *testing.T) {
	configuration := `zone "example.test" {
  type primary;
  allow-transfer { 192.0.2.53; 198.51.100.0/24; 2001:db8::/48; ::ffff:203.0.113.0/120; };
};`
	report, err := AnalyzeBINDConfig([]byte(configuration))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig: %v", err)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal BIND report: %v", err)
	}
	var decoded struct {
		Zones []struct {
			TransferNetworks []string `json:"transfer_networks"`
		} `json:"zones"`
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("decode BIND report: %v", err)
	}
	if len(decoded.Zones) != 1 || strings.Join(decoded.Zones[0].TransferNetworks, ",") != "192.0.2.53/32,198.51.100.0/24,2001:db8::/48,203.0.113.0/24" {
		t.Fatalf("transfer networks = %#v, want canonical IP and CIDR entries", report.Zones)
	}
	if reportContainsDirective(report.Unmapped, "allow-transfer") {
		t.Fatalf("address-based transfer ACL was reported unmapped: %#v", report.Unmapped)
	}
}

func TestAnalyzeBINDConfigResolvesNamedTransferACLs(t *testing.T) {
	configuration := `zone "example.test" {
  type primary;
  allow-transfer { internal; };
};
acl "internal" { nested; 192.0.2.53; };
acl "nested" { 198.51.100.0/24; };
`
	report, err := AnalyzeBINDConfig([]byte(configuration))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig: %v", err)
	}
	if len(report.Zones) != 1 || strings.Join(report.Zones[0].TransferNetworks, ",") != "198.51.100.0/24,192.0.2.53/32" {
		t.Fatalf("resolved transfer networks = %#v, want nested and direct ACL entries", report.Zones)
	}
	if reportContainsDirective(report.Unmapped, "allow-transfer") {
		t.Fatalf("supported named transfer ACL was reported unmapped: %#v", report.Unmapped)
	}
}

func TestAnalyzeBINDConfigMapsLocalhostTransferACL(t *testing.T) {
	tests := []struct {
		name          string
		aclDefinition string
	}{
		{name: "direct"},
		{name: "named", aclDefinition: `acl "loopback-only" { localhost; };`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			aclName := "localhost"
			if test.aclDefinition != "" {
				aclName = "loopback-only"
			}
			configuration := `zone "example.test" { type primary; allow-transfer { ` + aclName + `; }; };` + test.aclDefinition
			report, err := AnalyzeBINDConfig([]byte(configuration))
			if err != nil {
				t.Fatalf("AnalyzeBINDConfig: %v", err)
			}
			if len(report.Zones) != 1 || strings.Join(report.Zones[0].TransferNetworks, ",") != "127.0.0.0/8,::1/128" {
				t.Fatalf("localhost transfer networks = %#v", report.Zones)
			}
			if reportContainsDirective(report.Unmapped, "allow-transfer") {
				t.Fatalf("localhost transfer ACL was reported unmapped: %#v", report.Unmapped)
			}
		})
	}
}

func TestAnalyzeBINDConfigRejectsUnsafeNamedTransferACLs(t *testing.T) {
	tests := []struct {
		name          string
		aclDefinition string
	}{
		{name: "unknown", aclDefinition: ""},
		{name: "cycle", aclDefinition: `acl "internal" { nested; }; acl "nested" { internal; };`},
		{name: "negative", aclDefinition: `acl "internal" { !192.0.2.0/24; };`},
		{name: "unrestricted", aclDefinition: `acl "internal" { any; };`},
		{name: "dynamic localnets", aclDefinition: `acl "internal" { localnets; };`},
		{name: "duplicate definition", aclDefinition: `acl "internal" { 192.0.2.0/24; }; acl "internal" { 198.51.100.0/24; };`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configuration := `zone "example.test" { type primary; allow-transfer { internal; }; };` + test.aclDefinition
			report, err := AnalyzeBINDConfig([]byte(configuration))
			if err != nil {
				t.Fatalf("AnalyzeBINDConfig: %v", err)
			}
			if len(report.Zones) != 1 || !report.Zones[0].HasUnsupportedDirective || !reportContainsDirective(report.Unmapped, "allow-transfer") {
				t.Fatalf("unsafe ACL was not reported for review: %+v", report)
			}
			if len(report.Zones[0].TransferNetworks) != 0 {
				t.Fatalf("unsafe ACL yielded transfer networks: %v", report.Zones[0].TransferNetworks)
			}
			if report.Zones[0].PermissiveTransfer != (test.name == "unrestricted") {
				t.Fatalf("permissive transfer classification = %v for %q", report.Zones[0].PermissiveTransfer, test.name)
			}
		})
	}
}

func TestAnalyzeBINDConfigIdentifiesPermissiveTransferACLs(t *testing.T) {
	tests := []struct {
		name          string
		configuration string
	}{
		{name: "any", configuration: `zone "example.test" { type primary; allow-transfer { any; }; };`},
		{name: "IPv4 default route", configuration: `zone "example.test" { type primary; allow-transfer { 0.0.0.0/0; }; };`},
		{name: "IPv6 default route", configuration: `zone "example.test" { type primary; allow-transfer { ::/0; }; };`},
		{name: "IPv4-mapped default route", configuration: `zone "example.test" { type primary; allow-transfer { ::ffff:0:0/96; }; };`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report, err := AnalyzeBINDConfig([]byte(test.configuration))
			if err != nil {
				t.Fatalf("AnalyzeBINDConfig: %v", err)
			}
			if len(report.Zones) != 1 || !report.Zones[0].PermissiveTransfer || !report.Zones[0].HasUnsupportedDirective {
				t.Fatalf("permissive transfer policy was not flagged for review: %+v", report)
			}
		})
	}
}

func TestAnalyzeBINDConfigReportsDuplicateKeyDeclarations(t *testing.T) {
	report, err := AnalyzeBINDConfig([]byte(`key "transfer.example.test" { algorithm hmac-sha256; secret "YQ=="; };
key "TRANSFER.example.test." { algorithm hmac-sha256; secret "Yg=="; };`))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig: %v", err)
	}
	if !reportContainsDirective(report.Unmapped, "key") || !strings.Contains(reportFindingReason(report.Unmapped, "key"), "duplicate key declarations") {
		t.Fatalf("duplicate key declarations were not reported: %#v", report.Unmapped)
	}
}

func TestAnalyzeBINDConfigCredentialCallbackDoesNotExposeSecretsInReport(t *testing.T) {
	configuration := `key "transfer-key" { algorithm hmac-sha256; secret "c2VjcmV0"; };
zone "secondary.example.test" { type slave; masters { 192.0.2.53 key "transfer-key"; }; };`
	var credentials []string
	report, err := AnalyzeBINDConfigWithCredentials([]byte(configuration), func(name, algorithm, secret string) {
		credentials = append(credentials, name+"|"+algorithm+"|"+secret)
	})
	if err != nil {
		t.Fatalf("AnalyzeBINDConfigWithCredentials: %v", err)
	}
	if len(credentials) != 1 || credentials[0] != "transfer-key|hmac-sha256|c2VjcmV0" {
		t.Fatalf("credential callback values = %#v", credentials)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal BIND report: %v", err)
	}
	if strings.Contains(string(encoded), "c2VjcmV0") || len(report.Zones) != 1 ||
		len(report.Zones[0].PrimaryKeyNames) != 1 || report.Zones[0].PrimaryKeyNames[0] != "transfer-key" {
		t.Fatal("BIND report leaked key material or omitted its key association")
	}
}

func TestAnalyzeBINDConfigPreservesMasterPortsAndKeyAssociations(t *testing.T) {
	configuration := `zone "secondary.example.test" {
  type slave;
  masters {
    192.0.2.53 port 5353 key "v4-key";
    2001:db8::53 port 5300 key "v6-key";
    192.0.2.54;
  };
};`
	report, err := AnalyzeBINDConfig([]byte(configuration))
	if err != nil {
		t.Fatalf("AnalyzeBINDConfig: %v", err)
	}
	if len(report.Zones) != 1 || len(report.Zones[0].Primaries) != 3 ||
		report.Zones[0].Primaries[0] != "192.0.2.53:5353" ||
		report.Zones[0].Primaries[1] != "[2001:db8::53]:5300" ||
		report.Zones[0].Primaries[2] != "192.0.2.54" ||
		len(report.Zones[0].PrimaryKeyNames) != 3 ||
		report.Zones[0].PrimaryKeyNames[0] != "v4-key" ||
		report.Zones[0].PrimaryKeyNames[1] != "v6-key" ||
		report.Zones[0].PrimaryKeyNames[2] != "" {
		t.Fatalf("master endpoint/key mapping = %+v", report.Zones[0])
	}
}

func TestAnalyzeBINDConfigRejectsMalformedInput(t *testing.T) {
	for _, configuration := range []string{
		`options { recursion yes;`,
		`zone "example.test { type master; };`,
		`options { recursion yes; }; }`,
		strings.Repeat("options {", maxBINDConfigDepth+1) + "recursion yes;" + strings.Repeat("};", maxBINDConfigDepth+1),
		strings.Repeat("x;", maxBINDConfigTokens/2+1),
	} {
		if _, err := AnalyzeBINDConfig([]byte(configuration)); err == nil {
			t.Errorf("AnalyzeBINDConfig(%q) succeeded, want a parse error", configuration)
		}
	}
}

func reportContainsDirective(findings []BINDConfigFinding, directive string) bool {
	for _, finding := range findings {
		if finding.Directive == directive {
			return true
		}
	}
	return false
}

func reportFindingReason(findings []BINDConfigFinding, directive string) string {
	for _, finding := range findings {
		if finding.Directive == directive {
			return finding.Reason
		}
	}
	return ""
}
