package dns

import (
	"net"
	"strconv"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestParseUpdateRequestMapsPrerequisitesAndOperations(t *testing.T) {
	message := new(mdns.Msg)
	message.SetUpdate("Example.COM.")
	message.Id = 42
	message.Answer = []mdns.RR{
		&mdns.ANY{Hdr: mdns.RR_Header{Name: "host.example.com.", Rrtype: mdns.TypeANY, Class: mdns.ClassANY}},
		&mdns.ANY{Hdr: mdns.RR_Header{Name: "new.example.com.", Rrtype: mdns.TypeAAAA, Class: mdns.ClassNONE}},
		&mdns.ANY{Hdr: mdns.RR_Header{Name: "host.example.com.", Rrtype: mdns.TypeAAAA, Class: mdns.ClassANY}},
		&mdns.ANY{Hdr: mdns.RR_Header{Name: "unused.example.com.", Rrtype: mdns.TypeANY, Class: mdns.ClassNONE}},
	}
	valuePrerequisite, err := mdns.NewRR("host.example.com. 0 IN A 192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	secondValuePrerequisite, err := mdns.NewRR("host.example.com. 0 IN A 192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	message.Answer = append(message.Answer, valuePrerequisite, secondValuePrerequisite)
	add, err := mdns.NewRR("new.example.com. 300 IN A 192.0.2.20")
	if err != nil {
		t.Fatal(err)
	}
	message.Ns = []mdns.RR{
		add,
		&mdns.ANY{Hdr: mdns.RR_Header{Name: "old.example.com.", Rrtype: mdns.TypeMX, Class: mdns.ClassANY}},
		&mdns.ANY{Hdr: mdns.RR_Header{Name: "old.example.com.", Rrtype: mdns.TypeANY, Class: mdns.ClassANY}},
		&mdns.A{Hdr: mdns.RR_Header{Name: "old.example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassNONE}, A: net.IP{192, 0, 2, 9}},
	}
	glue, err := mdns.NewRR("ns.external.test. 300 IN A 192.0.2.53")
	if err != nil {
		t.Fatal(err)
	}
	message.Extra = []mdns.RR{glue}
	decoded := roundTripDNSMessage(t, message)

	update, rcode, err := ParseUpdateRequest(decoded)
	if err != nil || rcode != mdns.RcodeSuccess {
		t.Fatalf("ParseUpdateRequest() = %#v, rcode %d, error %v", update, rcode, err)
	}
	if update.ID != 42 || update.ZoneName != "example.com." || update.ZoneClass != mdns.ClassINET {
		t.Fatalf("update zone identity = %#v", update)
	}
	wantPrerequisites := []UpdatePrerequisiteKind{
		UpdateNameInUse, UpdateRRsetNotExists, UpdateRRsetExists, UpdateNameNotInUse, UpdateRRsetEquals,
	}
	if len(update.Prerequisites) != len(wantPrerequisites) {
		t.Fatalf("prerequisites = %#v", update.Prerequisites)
	}
	for index, want := range wantPrerequisites {
		if update.Prerequisites[index].Kind != want {
			t.Errorf("prerequisite %d kind = %d, want %d", index, update.Prerequisites[index].Kind, want)
		}
	}
	if len(update.Prerequisites[4].Records) != 2 {
		t.Fatalf("value-dependent prerequisite RRset = %#v", update.Prerequisites[4])
	}
	wantKinds := []UpdateOperationKind{UpdateAddRecord, UpdateDeleteRRset, UpdateDeleteName, UpdateDeleteRecord}
	if len(update.Operations) != len(wantKinds) {
		t.Fatalf("operations = %#v", update.Operations)
	}
	for index, want := range wantKinds {
		if update.Operations[index].Kind != want {
			t.Errorf("operation %d kind = %d, want %d", index, update.Operations[index].Kind, want)
		}
	}
	if len(update.AdditionalData) != 1 || update.AdditionalData[0].Header().Name != "ns.external.test." {
		t.Fatalf("additional data = %#v", update.AdditionalData)
	}
	if update.Operations[0].Record.Header().Class != mdns.ClassINET || update.Operations[0].Record.Header().Ttl != 300 {
		t.Fatalf("addition record = %v", update.Operations[0].Record)
	}
}

func TestParseUpdateRequestReturnsRFCResponseCodes(t *testing.T) {
	valid := new(mdns.Msg)
	valid.SetUpdate("example.com.")
	outside, err := mdns.NewRR("host.other.test. 60 IN A 192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	badPrerequisite := &mdns.ANY{Hdr: mdns.RR_Header{Name: "host.example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassANY, Ttl: 1}}
	badDelete := &mdns.ANY{Hdr: mdns.RR_Header{Name: "host.example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassANY, Ttl: 1}}
	nonUpdate := new(mdns.Msg)
	nonUpdate.SetQuestion("example.com.", mdns.TypeSOA)
	tests := []struct {
		name  string
		input *mdns.Msg
		want  int
	}{
		{name: "not update opcode", input: nonUpdate, want: mdns.RcodeNotImplemented},
		{name: "wrong zone qtype", input: updateWithQuestion(t, "example.com.", mdns.TypeA, mdns.ClassINET), want: mdns.RcodeFormatError},
		{name: "outside zone prerequisite", input: updateWithSection(valid, true, outside), want: mdns.RcodeNotZone},
		{name: "nonzero prerequisite ttl", input: updateWithSection(valid, true, badPrerequisite), want: mdns.RcodeFormatError},
		{name: "nonzero delete ttl", input: updateWithSection(valid, false, badDelete), want: mdns.RcodeFormatError},
		{name: "malformed zone count", input: &mdns.Msg{MsgHdr: mdns.MsgHdr{Opcode: mdns.OpcodeUpdate}}, want: mdns.RcodeFormatError},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decoded := roundTripDNSMessage(t, test.input)
			if _, rcode, err := ParseUpdateRequest(decoded); err == nil || rcode != test.want {
				t.Fatalf("ParseUpdateRequest() rcode %d, error %v; want %d and an error", rcode, err, test.want)
			}
		})
	}
}

func TestParseUpdateRequestRejectsQueryMetaTypes(t *testing.T) {
	tests := []struct {
		name    string
		section string
		class   uint16
		typ     uint16
	}{
		{name: "zone class ANY", class: mdns.ClassINET, typ: mdns.TypeANY},
		{name: "zone class AXFR", class: mdns.ClassINET, typ: mdns.TypeAXFR},
		{name: "zone class IXFR", class: mdns.ClassINET, typ: mdns.TypeIXFR},
		{name: "zone class MAILA", class: mdns.ClassINET, typ: mdns.TypeMAILA},
		{name: "zone class MAILB", class: mdns.ClassINET, typ: mdns.TypeMAILB},
		{name: "ANY class AXFR", class: mdns.ClassANY, typ: mdns.TypeAXFR},
		{name: "ANY class IXFR", class: mdns.ClassANY, typ: mdns.TypeIXFR},
		{name: "ANY class MAILA", class: mdns.ClassANY, typ: mdns.TypeMAILA},
		{name: "ANY class MAILB", class: mdns.ClassANY, typ: mdns.TypeMAILB},
		{name: "NONE class ANY", class: mdns.ClassNONE, typ: mdns.TypeANY},
		{name: "NONE class AXFR", class: mdns.ClassNONE, typ: mdns.TypeAXFR},
		{name: "NONE class IXFR", class: mdns.ClassNONE, typ: mdns.TypeIXFR},
		{name: "NONE class MAILA", class: mdns.ClassNONE, typ: mdns.TypeMAILA},
		{name: "NONE class MAILB", class: mdns.ClassNONE, typ: mdns.TypeMAILB},
		{name: "zone class OPT addition", class: mdns.ClassINET, typ: mdns.TypeOPT},
		{name: "zone class TKEY addition", class: mdns.ClassINET, typ: mdns.TypeTKEY},
		{name: "zone class TSIG addition", class: mdns.ClassINET, typ: mdns.TypeTSIG},
		{name: "ANY class OPT delete", class: mdns.ClassANY, typ: mdns.TypeOPT},
		{name: "ANY class TKEY delete", class: mdns.ClassANY, typ: mdns.TypeTKEY},
		{name: "ANY class TSIG delete", class: mdns.ClassANY, typ: mdns.TypeTSIG},
		{name: "NONE class OPT delete", class: mdns.ClassNONE, typ: mdns.TypeOPT},
		{name: "NONE class TKEY delete", class: mdns.ClassNONE, typ: mdns.TypeTKEY},
		{name: "NONE class TSIG delete", class: mdns.ClassNONE, typ: mdns.TypeTSIG},
		{name: "ANY class OPT prerequisite", section: "prerequisite", class: mdns.ClassANY, typ: mdns.TypeOPT},
		{name: "ANY class TKEY prerequisite", section: "prerequisite", class: mdns.ClassANY, typ: mdns.TypeTKEY},
		{name: "ANY class TSIG prerequisite", section: "prerequisite", class: mdns.ClassANY, typ: mdns.TypeTSIG},
		{name: "NONE class OPT prerequisite", section: "prerequisite", class: mdns.ClassNONE, typ: mdns.TypeOPT},
		{name: "NONE class TKEY prerequisite", section: "prerequisite", class: mdns.ClassNONE, typ: mdns.TypeTKEY},
		{name: "NONE class TSIG prerequisite", section: "prerequisite", class: mdns.ClassNONE, typ: mdns.TypeTSIG},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			message := new(mdns.Msg)
			message.SetUpdate("example.com.")
			record := &mdns.ANY{Hdr: mdns.RR_Header{
				Name: "host.example.com.", Rrtype: test.typ, Class: test.class,
			}}
			if test.section == "prerequisite" {
				message.Answer = []mdns.RR{record}
			} else {
				message.Ns = []mdns.RR{record}
			}
			decoded := roundTripDNSMessage(t, message)
			if _, rcode, err := ParseUpdateRequest(decoded); err == nil || rcode != mdns.RcodeFormatError {
				t.Fatalf("ParseUpdateRequest() rcode %d, error %v; want FORMERR", rcode, err)
			}
		})
	}

	t.Run("ANY class ANY is a valid delete-name operation", func(t *testing.T) {
		message := new(mdns.Msg)
		message.SetUpdate("example.com.")
		message.Ns = []mdns.RR{&mdns.ANY{Hdr: mdns.RR_Header{
			Name: "host.example.com.", Rrtype: mdns.TypeANY, Class: mdns.ClassANY,
		}}}
		update, rcode, err := ParseUpdateRequest(roundTripDNSMessage(t, message))
		if err != nil || rcode != mdns.RcodeSuccess || len(update.Operations) != 1 || update.Operations[0].Kind != UpdateDeleteName {
			t.Fatalf("ParseUpdateRequest() = %#v, rcode %d, error %v; want one delete-name operation", update, rcode, err)
		}
	})
}

func TestParseUpdateRequestRejectsUnrecognizedUpdateTypes(t *testing.T) {
	const unknownType = 65400
	tests := []struct {
		name  string
		class uint16
	}{
		{name: "addition", class: mdns.ClassINET},
		{name: "RRset delete", class: mdns.ClassANY},
		{name: "single-record delete", class: mdns.ClassNONE},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			message := new(mdns.Msg)
			message.SetUpdate("example.com.")
			var record mdns.RR
			if test.class == mdns.ClassINET {
				value, err := mdns.NewRR("host.example.com. 0 IN TYPE65400 \\# 1 FF")
				if err != nil {
					t.Fatalf("construct unknown RR: %v", err)
				}
				record = value
			} else {
				record = &mdns.ANY{Hdr: mdns.RR_Header{Name: "host.example.com.", Rrtype: unknownType, Class: test.class}}
			}
			message.Ns = []mdns.RR{record}
			if _, rcode, err := ParseUpdateRequest(roundTripDNSMessage(t, message)); err == nil || rcode != mdns.RcodeFormatError {
				t.Fatalf("ParseUpdateRequest() rcode %d, error %v; want FORMERR", rcode, err)
			}
		})
	}
}

func TestParseUpdateRequestAllowsUnrecognizedPrerequisiteTypes(t *testing.T) {
	const unknownType = 65400
	tests := []struct {
		name  string
		class uint16
	}{
		{name: "value-dependent", class: mdns.ClassINET},
		{name: "RRset exists", class: mdns.ClassANY},
		{name: "RRset does not exist", class: mdns.ClassNONE},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			message := new(mdns.Msg)
			message.SetUpdate("example.com.")
			var current []mdns.RR
			var record mdns.RR
			if test.class == mdns.ClassINET {
				value, err := mdns.NewRR("host.example.com. 0 IN TYPE65400 \\# 1 FF")
				if err != nil {
					t.Fatalf("construct unknown RR: %v", err)
				}
				record = value
				zoneRecord, err := mdns.NewRR("host.example.com. 60 IN TYPE65400 \\# 1 FF")
				if err != nil {
					t.Fatalf("construct zone unknown RR: %v", err)
				}
				current = []mdns.RR{zoneRecord}
			} else {
				record = &mdns.ANY{Hdr: mdns.RR_Header{Name: "host.example.com.", Rrtype: unknownType, Class: test.class}}
				if test.class == mdns.ClassANY {
					zoneRecord, err := mdns.NewRR("host.example.com. 60 IN TYPE65400 \\# 1 FF")
					if err != nil {
						t.Fatalf("construct zone unknown RR: %v", err)
					}
					current = []mdns.RR{zoneRecord}
				}
			}
			message.Answer = []mdns.RR{record}
			update, rcode, err := ParseUpdateRequest(roundTripDNSMessage(t, message))
			if err != nil || rcode != mdns.RcodeSuccess || len(update.Prerequisites) != 1 {
				t.Fatalf("ParseUpdateRequest() = %#v, rcode %d, error %v; want accepted prerequisite", update, rcode, err)
			}
			if _, rcode, changed := ApplyUpdateRequest(update, current); rcode != mdns.RcodeSuccess || changed {
				t.Fatalf("ApplyUpdateRequest() rcode %d, changed %v; want successful prerequisite without changes", rcode, changed)
			}
		})
	}
}

func TestApplyUpdateRequestEvaluatesPrerequisitesAndAppliesAtomically(t *testing.T) {
	current := []mdns.RR{
		updateTestRR(t, "host.example.com. 60 IN A 192.0.2.10"),
		updateTestRR(t, "host.example.com. 60 IN TXT \"owned\""),
	}
	update := UpdateRequest{
		ZoneName:  "example.com.",
		ZoneClass: mdns.ClassINET,
		Prerequisites: []UpdatePrerequisite{{
			Kind: UpdateRRsetEquals,
			Name: "host.example.com.",
			Type: mdns.TypeA,
			Records: []mdns.RR{
				updateTestRR(t, "HOST.example.com. 0 IN A 192.0.2.10"),
			},
		}},
		Operations: []UpdateOperation{
			{Kind: UpdateDeleteRRset, Name: "host.example.com.", Type: mdns.TypeA},
			{Kind: UpdateAddRecord, Name: "new.example.com.", Record: updateTestRR(t, "new.example.com. 300 IN AAAA 2001:db8::10")},
		},
	}
	updated, rcode, changed := ApplyUpdateRequest(update, current)
	if rcode != mdns.RcodeSuccess || !changed {
		t.Fatalf("ApplyUpdateRequest() rcode=%d changed=%v", rcode, changed)
	}
	if len(updated) != 2 || updated[0].Header().Rrtype != mdns.TypeTXT || updated[1].Header().Rrtype != mdns.TypeAAAA {
		t.Fatalf("updated records = %v", updated)
	}
	if len(current) != 2 || current[0].Header().Rrtype != mdns.TypeA {
		t.Fatalf("input records were mutated: %v", current)
	}

	update.Prerequisites[0].Records[0] = updateTestRR(t, "host.example.com. 0 IN A 192.0.2.99")
	failed, rcode, changed := ApplyUpdateRequest(update, current)
	if rcode != mdns.RcodeNXRrset || changed || failed != nil {
		t.Fatalf("failed prerequisite result = records %v, rcode %d, changed %v", failed, rcode, changed)
	}
}

func TestApplyUpdateRequestProtectsApexRecordsAndNXT(t *testing.T) {
	zone := "example.com."
	current := []mdns.RR{
		updateTestRR(t, "example.com. 300 IN SOA ns.example.com. hostmaster.example.com. 5 3600 600 1209600 300"),
		updateTestRR(t, "example.com. 300 IN NS ns1.example.com."),
		updateTestRR(t, "example.com. 300 IN NS ns2.example.com."),
		updateTestRR(t, "host.example.com. 60 IN A 192.0.2.10"),
		updateTestRR(t, "legacy.example.com. 60 IN NXT next.example.com. A NS SOA NXT"),
	}
	update := UpdateRequest{
		ZoneName: zone, ZoneClass: mdns.ClassINET,
		Operations: []UpdateOperation{
			{Kind: UpdateDeleteName, Name: zone, Type: mdns.TypeANY},
			{Kind: UpdateDeleteName, Name: "host.example.com.", Type: mdns.TypeANY},
		},
	}
	updated, rcode, changed := ApplyUpdateRequest(update, current)
	if rcode != mdns.RcodeSuccess || !changed {
		t.Fatalf("apex delete = rcode %d, changed %v; want successful change", rcode, changed)
	}
	if len(updated) != 4 {
		t.Fatalf("records after apex delete = %v; want SOA, both NS, and protected NXT", updated)
	}
	for _, want := range []uint16{mdns.TypeSOA, mdns.TypeNS, mdns.TypeNS, mdns.TypeNXT} {
		found := false
		for _, record := range updated {
			if record.Header().Rrtype == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("protected record type %d was deleted: %v", want, updated)
		}
	}

	deleteLastNS := UpdateRequest{
		ZoneName: zone, ZoneClass: mdns.ClassINET,
		Operations: []UpdateOperation{{Kind: UpdateDeleteRecord, Name: zone, Type: mdns.TypeNS,
			Record: updateTestRR(t, "example.com. 0 NONE NS ns1.example.com.")}},
	}
	updated, rcode, changed = ApplyUpdateRequest(deleteLastNS, []mdns.RR{
		updateTestRR(t, "example.com. 300 IN SOA ns.example.com. hostmaster.example.com. 5 3600 600 1209600 300"),
		updateTestRR(t, "example.com. 300 IN NS ns1.example.com."),
	})
	if rcode != mdns.RcodeSuccess || changed || len(updated) != 2 {
		t.Fatalf("delete last apex NS = %v, rcode %d, changed %v; want unchanged SOA and NS", updated, rcode, changed)
	}

	deleteLastChildNS := UpdateRequest{
		ZoneName: zone, ZoneClass: mdns.ClassINET,
		Operations: []UpdateOperation{{Kind: UpdateDeleteRecord, Name: "child.example.com.", Type: mdns.TypeNS,
			Record: updateTestRR(t, "child.example.com. 0 NONE NS ns.child.example.com.")}},
	}
	updated, rcode, changed = ApplyUpdateRequest(deleteLastChildNS, []mdns.RR{
		updateTestRR(t, "example.com. 300 IN SOA ns.example.com. hostmaster.example.com. 5 3600 600 1209600 300"),
		updateTestRR(t, "example.com. 300 IN NS ns1.example.com."),
		updateTestRR(t, "child.example.com. 300 IN NS ns.child.example.com."),
	})
	if rcode != mdns.RcodeSuccess || !changed || len(updated) != 2 || countUpdateRRSet(updated, "child.example.com.", mdns.TypeNS) != 0 {
		t.Fatalf("delete last child delegation NS = %v, rcode %d, changed %v; want the child NS deleted", updated, rcode, changed)
	}
}

func TestApplyUpdateRequestFollowsRFC2136CNAMEAndDuplicateRules(t *testing.T) {
	current := []mdns.RR{
		updateTestRR(t, "host.example.com. 60 IN A 192.0.2.10"),
		updateTestRR(t, "alias.example.com. 60 IN CNAME old.example.com."),
		updateTestRR(t, "other-alias.example.com. 60 IN CNAME target.example.com."),
		updateTestRR(t, "www.example.com. 300 IN A 192.0.2.30"),
	}
	update := UpdateRequest{
		ZoneName: "example.com.", ZoneClass: mdns.ClassINET,
		Operations: []UpdateOperation{
			{Kind: UpdateAddRecord, Name: "host.example.com.", Type: mdns.TypeCNAME, Record: updateTestRR(t, "host.example.com. 60 IN CNAME target.example.com.")},
			{Kind: UpdateAddRecord, Name: "alias.example.com.", Type: mdns.TypeCNAME, Record: updateTestRR(t, "alias.example.com. 120 IN CNAME new.example.com.")},
			{Kind: UpdateAddRecord, Name: "other-alias.example.com.", Type: mdns.TypeA, Record: updateTestRR(t, "other-alias.example.com. 60 IN A 192.0.2.40")},
			{Kind: UpdateAddRecord, Name: "www.example.com.", Type: mdns.TypeA, Record: updateTestRR(t, "www.example.com. 60 IN A 192.0.2.30")},
		},
	}
	updated, rcode, changed := ApplyUpdateRequest(update, current)
	if rcode != mdns.RcodeSuccess || !changed || len(updated) != 4 {
		t.Fatalf("CNAME and duplicate update = %v, rcode %d, changed %v; want four records and a change", updated, rcode, changed)
	}
	if countUpdateRRSet(updated, "host.example.com.", mdns.TypeCNAME) != 0 || countUpdateRRSet(updated, "host.example.com.", mdns.TypeA) != 1 {
		t.Errorf("CNAME conflicting with existing A was not ignored: %v", updated)
	}
	if countUpdateRRSet(updated, "other-alias.example.com.", mdns.TypeA) != 0 || countUpdateRRSet(updated, "other-alias.example.com.", mdns.TypeCNAME) != 1 {
		t.Errorf("A conflicting with existing CNAME was not ignored: %v", updated)
	}
	if countUpdateRRSet(updated, "alias.example.com.", mdns.TypeCNAME) != 1 || updated[1].Header().Ttl != 120 || updated[1].(*mdns.CNAME).Target != "new.example.com." {
		t.Errorf("existing CNAME was not replaced: %v", updated)
	}
	if countUpdateRRSet(updated, "www.example.com.", mdns.TypeA) != 1 || updated[3].Header().Ttl != 60 {
		t.Errorf("duplicate RDATA did not replace the RR with the new TTL: %v", updated)
	}
}

func TestApplyUpdateRequestReplacesWKSByAddressAndProtocol(t *testing.T) {
	tests := []struct {
		name        string
		updatedData string
		wantCount   int
	}{
		{name: "different service bitmap replaces", updatedData: "C000020A068040", wantCount: 1},
		{name: "different address appends", updatedData: "C000020B068040", wantCount: 2},
		{name: "different protocol appends", updatedData: "C000020A078040", wantCount: 2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			current := updateTestRR(t, `host.example.com. 60 IN TYPE11 \# 7 C000020A068000`)
			updatedRecord := updateTestRR(t, "host.example.com. 120 IN TYPE11 \\# 7 "+test.updatedData)
			update := UpdateRequest{
				ZoneName: "example.com.", ZoneClass: mdns.ClassINET,
				Operations: []UpdateOperation{{
					Kind: UpdateAddRecord, Name: "host.example.com.", Type: updateTypeWKS, Record: updatedRecord,
				}},
			}

			updated, rcode, changed := ApplyUpdateRequest(update, []mdns.RR{current})
			if rcode != mdns.RcodeSuccess || !changed || len(updated) != test.wantCount {
				t.Fatalf("WKS update = %v, rcode %d, changed %v; want %d records", updated, rcode, changed, test.wantCount)
			}
			if test.wantCount == 1 {
				if got, want := updated[0].String(), updatedRecord.String(); got != want {
					t.Fatalf("WKS duplicate = %q, want replacement %q", got, want)
				}
			}
		})
	}
}

func TestApplyUpdateRequestUsesFullWKSDataForDeleteAndPrerequisite(t *testing.T) {
	current := updateTestRR(t, `host.example.com. 60 IN TYPE11 \# 7 C000020A068000`)
	differentBitmap := updateTestRR(t, `host.example.com. 0 NONE TYPE11 \# 7 C000020A068040`)
	zoneRecord := updateTestRR(t, `host.example.com. 60 IN TYPE11 \# 7 C000020A068000`)

	delete := UpdateRequest{
		ZoneName: "example.com.", ZoneClass: mdns.ClassINET,
		Operations: []UpdateOperation{{
			Kind: UpdateDeleteRecord, Name: "host.example.com.", Type: updateTypeWKS, Record: differentBitmap,
		}},
	}
	updated, rcode, changed := ApplyUpdateRequest(delete, []mdns.RR{current})
	if rcode != mdns.RcodeSuccess || changed || len(updated) != 1 || updated[0].String() != zoneRecord.String() {
		t.Fatalf("delete by different WKS bitmap = %v, rcode %d, changed %v; want original record", updated, rcode, changed)
	}

	prerequisite := UpdateRequest{
		ZoneName: "example.com.", ZoneClass: mdns.ClassINET,
		Prerequisites: []UpdatePrerequisite{{
			Kind: UpdateRRsetEquals, Name: "host.example.com.", Type: updateTypeWKS,
			Records: []mdns.RR{updateTestRR(t, `host.example.com. 0 IN TYPE11 \# 7 C000020A068040`)},
		}},
	}
	updated, rcode, changed = ApplyUpdateRequest(prerequisite, []mdns.RR{current})
	if rcode != mdns.RcodeNXRrset || changed || updated != nil {
		t.Fatalf("prerequisite with different WKS bitmap = %v, rcode %d, changed %v; want NXRRSET", updated, rcode, changed)
	}
}

func TestApplyUpdateRequestRequiresForwardSOASerial(t *testing.T) {
	current := []mdns.RR{updateTestRR(t, "example.com. 300 IN SOA ns.example.com. hostmaster.example.com. 4294967295 3600 600 1209600 300")}
	for _, test := range []struct {
		name   string
		serial uint32
		mname  string
		want   bool
	}{
		{name: "equal", serial: 4294967295},
		{name: "equal serial with changed SOA fields", serial: 4294967295, mname: "ns2.example.com."},
		{name: "lower", serial: 4294967294},
		{name: "wrap forward", serial: 0, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			mname := test.mname
			if mname == "" {
				mname = "ns.example.com."
			}
			candidate := updateTestRR(t, "example.com. 300 IN SOA "+mname+" hostmaster.example.com. "+
				strconv.FormatUint(uint64(test.serial), 10)+" 3600 600 1209600 300")
			update := UpdateRequest{
				ZoneName: "example.com.", ZoneClass: mdns.ClassINET,
				Operations: []UpdateOperation{{Kind: UpdateAddRecord, Name: "example.com.", Type: mdns.TypeSOA, Record: candidate}},
			}
			updated, rcode, changed := ApplyUpdateRequest(update, current)
			if rcode != mdns.RcodeSuccess || changed != test.want || len(updated) != 1 || updated[0].(*mdns.SOA).Serial != map[bool]uint32{true: test.serial, false: 4294967295}[test.want] {
				t.Fatalf("SOA serial update = %v, rcode %d, changed %v; want changed %v", updated, rcode, changed, test.want)
			}
		})
	}
}

func TestApplyUpdateRequestAppliesSOARulesAtEveryOwnerName(t *testing.T) {
	zone := "example.com."
	childSOA := updateTestRR(t, "child.example.com. 300 IN SOA ns.child.example.com. hostmaster.child.example.com. 10 3600 600 1209600 300")
	update := UpdateRequest{
		ZoneName: zone, ZoneClass: mdns.ClassINET,
		Operations: []UpdateOperation{{Kind: UpdateAddRecord, Name: "child.example.com.", Type: mdns.TypeSOA, Record: childSOA}},
	}
	updated, rcode, changed := ApplyUpdateRequest(update, nil)
	if rcode != mdns.RcodeSuccess || changed || len(updated) != 0 {
		t.Fatalf("SOA addition without an existing SOA = %v, rcode %d, changed %v; want ignored", updated, rcode, changed)
	}

	current := []mdns.RR{updateTestRR(t, "child.example.com. 300 IN SOA ns.child.example.com. hostmaster.child.example.com. 10 3600 600 1209600 300")}
	update.Operations[0].Record = updateTestRR(t, "child.example.com. 600 IN SOA ns2.child.example.com. hostmaster.child.example.com. 11 3600 600 1209600 300")
	updated, rcode, changed = ApplyUpdateRequest(update, current)
	if rcode != mdns.RcodeSuccess || !changed || len(updated) != 1 || updated[0].(*mdns.SOA).Serial != 11 || updated[0].Header().Ttl != 600 {
		t.Fatalf("forward child SOA update = %v, rcode %d, changed %v; want replacement", updated, rcode, changed)
	}
}

func TestApplyUpdateRequestPrerequisiteResponseCodes(t *testing.T) {
	current := []mdns.RR{
		updateTestRR(t, "host.example.com. 60 IN A 192.0.2.10"),
	}
	tests := []struct {
		name         string
		prerequisite UpdatePrerequisite
		want         int
	}{
		{name: "name exists", prerequisite: UpdatePrerequisite{Kind: UpdateNameInUse, Name: "host.example.com.", Type: mdns.TypeANY}, want: mdns.RcodeSuccess},
		{name: "name absent", prerequisite: UpdatePrerequisite{Kind: UpdateNameNotInUse, Name: "missing.example.com.", Type: mdns.TypeANY}, want: mdns.RcodeSuccess},
		{name: "name not absent", prerequisite: UpdatePrerequisite{Kind: UpdateNameNotInUse, Name: "host.example.com.", Type: mdns.TypeANY}, want: mdns.RcodeYXDomain},
		{name: "rrset exists", prerequisite: UpdatePrerequisite{Kind: UpdateRRsetExists, Name: "host.example.com.", Type: mdns.TypeA}, want: mdns.RcodeSuccess},
		{name: "rrset absent", prerequisite: UpdatePrerequisite{Kind: UpdateRRsetNotExists, Name: "host.example.com.", Type: mdns.TypeAAAA}, want: mdns.RcodeSuccess},
		{name: "rrset should exist", prerequisite: UpdatePrerequisite{Kind: UpdateRRsetExists, Name: "missing.example.com.", Type: mdns.TypeA}, want: mdns.RcodeNXRrset},
		{name: "rrset should be absent", prerequisite: UpdatePrerequisite{Kind: UpdateRRsetNotExists, Name: "host.example.com.", Type: mdns.TypeA}, want: mdns.RcodeYXRrset},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := evaluateUpdatePrerequisite(mdns.ClassINET, test.prerequisite, current)
			if got != test.want {
				t.Fatalf("evaluateUpdatePrerequisite() = %d, want %d", got, test.want)
			}
		})
	}
}

func TestValueDependentPrerequisiteComparesRRsetsAsSets(t *testing.T) {
	message := updateWithQuestion(t, "example.com.", mdns.TypeSOA, mdns.ClassINET)
	value := updateTestRR(t, "host.example.com. 0 IN A 192.0.2.10")
	message.Answer = []mdns.RR{value, mdns.Copy(value)}
	update, rcode, err := ParseUpdateRequest(roundTripDNSMessage(t, message))
	if err != nil || rcode != mdns.RcodeSuccess {
		t.Fatalf("ParseUpdateRequest() = rcode %d, error %v", rcode, err)
	}
	current := []mdns.RR{updateTestRR(t, "host.example.com. 60 IN A 192.0.2.10")}
	updated, rcode, changed := ApplyUpdateRequest(update, current)
	if rcode != mdns.RcodeSuccess || changed || len(updated) != 1 {
		t.Fatalf("duplicate prerequisite RRset = records %v, rcode %d, changed %v; want unchanged zone and success", updated, rcode, changed)
	}
}

func updateTestRR(t *testing.T, value string) mdns.RR {
	t.Helper()
	record, err := mdns.NewRR(value)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func updateWithQuestion(t *testing.T, zone string, qtype, qclass uint16) *mdns.Msg {
	t.Helper()
	message := new(mdns.Msg)
	message.SetUpdate(zone)
	message.Question[0].Qtype = qtype
	message.Question[0].Qclass = qclass
	return message
}

func updateWithSection(message *mdns.Msg, prerequisite bool, records ...mdns.RR) *mdns.Msg {
	copy := message.Copy()
	if prerequisite {
		copy.Answer = records
	} else {
		copy.Ns = records
	}
	return copy
}

func roundTripDNSMessage(t *testing.T, message *mdns.Msg) *mdns.Msg {
	t.Helper()
	wire, err := message.Pack()
	if err != nil {
		t.Fatalf("pack DNS message: %v", err)
	}
	var decoded mdns.Msg
	if err := decoded.Unpack(wire); err != nil {
		t.Fatalf("unpack DNS message: %v", err)
	}
	return &decoded
}
