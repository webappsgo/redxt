package dns

import (
	"context"
	"errors"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

type testZoneSource struct {
	zone    Zone
	found   bool
	records []Record
	err     error
}

func (s testZoneSource) AuthoritativeZone(context.Context, string) (Zone, bool, error) {
	return s.zone, s.found, s.err
}

func (s testZoneSource) ZoneRecords(context.Context, int64) ([]Record, error) {
	return s.records, s.err
}

func testAuthoritative(records ...Record) *Authoritative {
	return NewAuthoritativeWithSource(testZoneSource{
		zone: Zone{
			ID:         4,
			Name:       "example.com.",
			Kind:       "primary",
			Serial:     2026112401,
			MName:      "ns1.example.com.",
			RName:      "hostmaster.example.com.",
			Refresh:    3600,
			Retry:      900,
			Expire:     1209600,
			MinimumTTL: 300,
			DefaultTTL: 3600,
		},
		found:   true,
		records: records,
	})
}

func query(name string, qtype uint16) *mdns.Msg {
	message := new(mdns.Msg)
	message.SetQuestion(mdns.Fqdn(name), qtype)
	return message
}

func TestAnswerAuthoritativeARecord(t *testing.T) {
	server := testAuthoritative(Record{
		Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true,
	})
	response := server.Answer(context.Background(), query("www.example.com", mdns.TypeA))
	if response.Rcode != mdns.RcodeSuccess || !response.Authoritative {
		t.Fatalf("response flags = rcode %d authoritative %t, want NOERROR and authoritative", response.Rcode, response.Authoritative)
	}
	if len(response.Answer) != 1 || response.Answer[0].String() != "www.example.com.\t120\tIN\tA\t192.0.2.10" {
		t.Fatalf("answer = %v, want the configured A record", response.Answer)
	}
}

func TestQueriesTotalCountsProcessedQuestions(t *testing.T) {
	server := testAuthoritative()
	server.Answer(context.Background(), query("www.example.com", mdns.TypeA))
	server.Answer(context.Background(), query("missing.example.com", mdns.TypeA))
	server.Answer(context.Background(), nil)
	if got := server.QueriesTotal(); got != 2 {
		t.Fatalf("QueriesTotal() = %d, want 2", got)
	}
	var nilServer *Authoritative
	if got := nilServer.QueriesTotal(); got != 0 {
		t.Fatalf("nil QueriesTotal() = %d, want 0", got)
	}
}

func TestQueriesLast24HoursUsesCurrentAndPreviousTwentyThreeBuckets(t *testing.T) {
	server := testAuthoritative()
	now := time.Date(2026, time.December, 3, 12, 45, 0, 0, time.UTC)
	server.recordQuery(now.Add(-24 * time.Hour))
	server.recordQuery(now.Add(-23 * time.Hour))
	server.recordQuery(now)
	if got := server.QueriesLast24Hours(now); got != 2 {
		t.Fatalf("QueriesLast24Hours() = %d, want current and 23-hour bucket only", got)
	}
	if got := server.QueriesLast24Hours(now.Add(24 * time.Hour)); got != 0 {
		t.Fatalf("QueriesLast24Hours() after one day = %d, want 0", got)
	}
}

func TestAnswerWildcardRecord(t *testing.T) {
	server := testAuthoritative(Record{
		Name: "*.example.com", Type: "A", TTL: 60, RData: "192.0.2.20", Healthy: true,
	})
	response := server.Answer(context.Background(), query("shop.example.com", mdns.TypeA))
	if response.Rcode != mdns.RcodeSuccess || !response.Authoritative || len(response.Answer) != 1 {
		t.Fatalf("response = %#v, want one authoritative answer", response)
	}
	if response.Answer[0].Header().Name != "shop.example.com." {
		t.Errorf("synthesized owner = %q, want queried name", response.Answer[0].Header().Name)
	}
}

func TestAnswerWildcardUsesEmptyNonTerminalAsClosestEncloser(t *testing.T) {
	records := []Record{
		Record{
			Name: "*.branch", Type: "A", TTL: 60, RData: "192.0.2.21", Healthy: true,
		},
		Record{
			Name: "leaf.branch", Type: "A", TTL: 60, RData: "192.0.2.22", Healthy: true,
		},
	}
	if _, err := usableRecords(records, "example.com."); err != nil {
		t.Fatalf("usableRecords() error = %v", err)
	}
	server := testAuthoritative(records...)
	response := server.Answer(context.Background(), query("missing.branch.example.com", mdns.TypeA))
	if response.Rcode != mdns.RcodeSuccess || !response.Authoritative || len(response.Answer) != 1 {
		t.Fatalf("response = %#v, want one authoritative synthesized answer", response)
	}
	if got := response.Answer[0].Header().Name; got != "missing.branch.example.com." {
		t.Errorf("synthesized owner = %q, want queried name", got)
	}
}

func TestAnswerEmptyNonTerminalBlocksParentWildcard(t *testing.T) {
	server := testAuthoritative(
		Record{
			Name: "*.example.com", Type: "A", TTL: 60, RData: "192.0.2.23", Healthy: true,
		},
		Record{
			Name: "leaf.branch.example.com", Type: "A", TTL: 60, RData: "192.0.2.24", Healthy: true,
		},
	)
	response := server.Answer(context.Background(), query("missing.branch.example.com", mdns.TypeA))
	if response.Rcode != mdns.RcodeNameError || len(response.Answer) != 0 {
		t.Fatalf("response = %#v, want NXDOMAIN because the closest encloser has no wildcard", response)
	}
}

func TestAnswerEmptyNonTerminalReturnsNoData(t *testing.T) {
	server := testAuthoritative(Record{
		Name: "leaf.branch", Type: "A", TTL: 60, RData: "192.0.2.25", Healthy: true,
	})
	response := server.Answer(context.Background(), query("branch.example.com", mdns.TypeA))
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("response = %#v, want authoritative NODATA", response)
	}
	if len(response.Ns) != 1 || response.Ns[0].Header().Rrtype != mdns.TypeSOA {
		t.Errorf("authority = %v, want negative SOA", response.Ns)
	}
}

func TestAnswerNegativeResponsesIncludeSOA(t *testing.T) {
	tests := []struct {
		name   string
		qname  string
		qtype  uint16
		rcode  int
		answer int
	}{
		{name: "nodata", qname: "www.example.com", qtype: mdns.TypeAAAA, rcode: mdns.RcodeSuccess},
		{name: "nxdomain", qname: "missing.example.com", qtype: mdns.TypeA, rcode: mdns.RcodeNameError},
	}
	server := testAuthoritative(Record{
		Name: "www", Type: "A", TTL: 60, RData: "192.0.2.30", Healthy: true,
	})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := server.Answer(context.Background(), query(tt.qname, tt.qtype))
			if response.Rcode != tt.rcode {
				t.Fatalf("rcode = %d, want %d", response.Rcode, tt.rcode)
			}
			if len(response.Answer) != tt.answer {
				t.Errorf("answer count = %d, want %d", len(response.Answer), tt.answer)
			}
			if len(response.Ns) != 1 || response.Ns[0].Header().Rrtype != mdns.TypeSOA {
				t.Errorf("authority = %v, want negative SOA", response.Ns)
			}
		})
	}
}

func TestAnswerApexSOA(t *testing.T) {
	response := testAuthoritative().Answer(context.Background(), query("example.com", mdns.TypeSOA))
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 1 || response.Answer[0].Header().Rrtype != mdns.TypeSOA {
		t.Fatalf("response = %#v, want apex SOA answer", response)
	}
	soa, ok := response.Answer[0].(*mdns.SOA)
	if !ok || soa.Serial != 2026112401 {
		t.Errorf("SOA = %#v, want stored serial", response.Answer[0])
	}
}

func TestAnswerCNAMEForOtherTypes(t *testing.T) {
	server := testAuthoritative(Record{
		Name: "alias", Type: "CNAME", TTL: 90, RData: "target.example.com.", Healthy: true,
	})
	response := server.Answer(context.Background(), query("alias.example.com", mdns.TypeA))
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 1 || response.Answer[0].Header().Rrtype != mdns.TypeCNAME {
		t.Fatalf("response = %#v, want CNAME answer", response)
	}
}

func TestAnswerServiceAndInternationalizedNames(t *testing.T) {
	server := testAuthoritative(
		Record{
			Name: "_sip._tcp", Type: "SRV", TTL: 120,
			RData: "0 5 5060 sipserver.example.com.", Healthy: true,
		},
		Record{
			Name: "bücher", Type: "A", TTL: 120,
			RData: "192.0.2.50", Healthy: true,
		},
	)
	service := server.Answer(context.Background(), query("_sip._tcp.example.com", mdns.TypeSRV))
	if service.Rcode != mdns.RcodeSuccess || len(service.Answer) != 1 || service.Answer[0].Header().Rrtype != mdns.TypeSRV {
		t.Errorf("service-label response = %#v, want SRV answer", service)
	}
	idn := server.Answer(context.Background(), query("xn--bcher-kva.example.com", mdns.TypeA))
	if idn.Rcode != mdns.RcodeSuccess || len(idn.Answer) != 1 || idn.Answer[0].Header().Name != "xn--bcher-kva.example.com." {
		t.Errorf("IDN response = %#v, want punycode A answer", idn)
	}
}

func TestAnswerANYUsesRFC8482MinimalResponse(t *testing.T) {
	server := testAuthoritative(Record{
		Name: "www", Type: "A", TTL: 90, RData: "192.0.2.40", Healthy: true,
	})
	response := server.Answer(context.Background(), query("www.example.com", mdns.TypeANY))
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 1 || response.Answer[0].Header().Rrtype != mdns.TypeHINFO {
		t.Fatalf("response = %#v, want RFC 8482 HINFO response", response)
	}
}

func TestAnswerRefusesNonAuthoritativeAndUnsupportedTransfer(t *testing.T) {
	missing := NewAuthoritativeWithSource(testZoneSource{})
	if got := missing.Answer(context.Background(), query("outside.example", mdns.TypeA)).Rcode; got != mdns.RcodeRefused {
		t.Errorf("unserved zone rcode = %d, want REFUSED", got)
	}
	if got := testAuthoritative().Answer(context.Background(), query("example.com", mdns.TypeAXFR)).Rcode; got != mdns.RcodeRefused {
		t.Errorf("AXFR rcode = %d, want REFUSED until transfer service is enabled", got)
	}
}

func TestAnswerMalformedQuestionAndRecord(t *testing.T) {
	invalid := query("example.com", mdns.TypeA)
	invalid.Question = append(invalid.Question, invalid.Question[0])
	if got := testAuthoritative().Answer(context.Background(), invalid).Rcode; got != mdns.RcodeFormatError {
		t.Errorf("multiple-question rcode = %d, want FORMERR", got)
	}
	badRecord := testAuthoritative(Record{
		Name: "broken", Type: "A", TTL: 30, RData: "not-an-address", Healthy: true,
	})
	if got := badRecord.Answer(context.Background(), query("broken.example.com", mdns.TypeA)).Rcode; got != mdns.RcodeServerFailure {
		t.Errorf("malformed record rcode = %d, want SERVFAIL", got)
	}
}

func TestAnswerDatabaseErrorReturnsServerFailure(t *testing.T) {
	server := NewAuthoritativeWithSource(testZoneSource{err: errors.New("storage unavailable")})
	if got := server.Answer(context.Background(), query("example.com", mdns.TypeA)).Rcode; got != mdns.RcodeServerFailure {
		t.Errorf("database error rcode = %d, want SERVFAIL", got)
	}
}
