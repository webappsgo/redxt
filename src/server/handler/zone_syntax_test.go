package handler

import (
	"strings"
	"testing"

	"github.com/webappsgo/redxt/src/service"
)

func TestBINDZoneImportHandlesGenerateAndGenericMasterFileSyntax(t *testing.T) {
	master := `$ORIGIN syntax.example.test.
$TTL 300
@ IN SOA ns.syntax.example.test. hostmaster.syntax.example.test. 2026121501 3600 600 1209600 300
@ IN NS ns.syntax.example.test.
$GENERATE 1-3 host$ IN A 192.0.2.$
* IN A 192.0.2.10
txt IN TXT "one" "two"
opaque IN TYPE65000 \# 2 AABB
mail IN MX (
  10 mailhost.syntax.example.test.
)
`
	_, records, err := parseBindZone("syntax.example.test", []byte(master), nil)
	if err != nil {
		t.Fatalf("parse BIND master file: %v", err)
	}
	if len(records) != 8 {
		t.Fatalf("parsed %d records, want 8: %+v", len(records), records)
	}
	for _, owner := range []string{"host1.syntax.example.test.", "host2.syntax.example.test.", "host3.syntax.example.test."} {
		if !hasBINDRecord(records, owner, "A", "") {
			t.Errorf("$GENERATE omitted %s", owner)
		}
	}
	if !hasBINDRecord(records, "*.syntax.example.test.", "A", "") {
		t.Fatal("wildcard owner was not imported")
	}
	if !hasBINDRecord(records, "txt.syntax.example.test.", "TXT", `"one" "two"`) {
		t.Fatal("multi-string TXT RDATA was not preserved")
	}
	if !hasBINDRecord(records, "opaque.syntax.example.test.", "TYPE65000", `\# 2 AABB`) {
		t.Fatal("RFC 3597 generic RDATA was not preserved")
	}
	if !hasBINDRecord(records, "mail.syntax.example.test.", "MX", "10 mailhost.syntax.example.test.") {
		t.Fatal("multi-line parenthesized RDATA was not imported")
	}
}

func hasBINDRecord(records []service.RecordInput, owner, recordType, rdata string) bool {
	for _, record := range records {
		if record.Name == owner && record.Type == recordType && (rdata == "" || strings.EqualFold(record.RData, rdata)) {
			return true
		}
	}
	return false
}
