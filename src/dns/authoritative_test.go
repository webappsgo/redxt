package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	dnstapwire "github.com/dnstap/golang-dnstap"
	mdns "github.com/miekg/dns"
)

type testZoneSource struct {
	zone         Zone
	found        bool
	records      []Record
	history      string
	historyFound bool
	err          error
}

func (s testZoneSource) AuthoritativeZone(context.Context, string) (Zone, bool, error) {
	return s.zone, s.found, s.err
}

func (s testZoneSource) ZoneRecords(context.Context, int64) ([]Record, error) {
	return s.records, s.err
}

func (s testZoneSource) ZoneTransferSnapshot(_ context.Context, zoneID int64, _ uint32, _ bool) (Zone, []Record, string, bool, error) {
	if !s.found || s.zone.ID != zoneID {
		return Zone{}, nil, "", false, nil
	}
	return s.zone, s.records, s.history, s.historyFound, s.err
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
			SOATTL:     600,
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

type captureDNSResponseWriter struct {
	network  string
	response *mdns.Msg
	remote   net.Addr
}

func (w *captureDNSResponseWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53, Zone: w.network}
}

func (w *captureDNSResponseWriter) RemoteAddr() net.Addr {
	if w.remote != nil {
		return w.remote
	}
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 53000, Zone: w.network}
}

func (w *captureDNSResponseWriter) WriteMsg(message *mdns.Msg) error {
	w.response = message.Copy()
	return nil
}

func (*captureDNSResponseWriter) Write([]byte) (int, error) { return 0, nil }
func (*captureDNSResponseWriter) Close() error              { return nil }
func (*captureDNSResponseWriter) TsigStatus() error         { return nil }
func (*captureDNSResponseWriter) TsigTimersOnly(bool)       {}
func (*captureDNSResponseWriter) Hijack()                   {}

func TestQueryAuditAnonymizesClientAndCapturesOutcome(t *testing.T) {
	server := testAuthoritative()
	var event QueryAuditEvent
	called := 0
	server.SetQueryAuditHandler(func(_ context.Context, got QueryAuditEvent) {
		event = got
		called++
	})
	writer := &captureDNSResponseWriter{
		network: "udp",
		remote:  &net.UDPAddr{IP: net.ParseIP("198.51.100.129"), Port: 53000},
	}
	server.ServeDNS(writer, query("www.example.com", mdns.TypeA))
	if called != 1 {
		t.Fatalf("audit callback count = %d, want 1", called)
	}
	if event.ZoneID != 4 || event.ClientIP != "198.51.100.0/24" || event.Transport != "do53" || event.QName != "www.example.com." || event.QType != "A" || event.QClass != "IN" {
		t.Fatalf("unexpected query audit metadata: %+v", event)
	}
	if event.RCode != "NXDOMAIN" || event.AnswerCount != 0 || event.LatencyUS < 0 {
		t.Fatalf("unexpected query audit result: %+v", event)
	}
	if len(event.Answer) != 0 {
		t.Fatalf("negative answer records = %#v, want empty list", event.Answer)
	}
}

func TestServeDNSReportsCompletedQueryToDnstapObserver(t *testing.T) {
	server := testAuthoritative()
	var gotRequest, gotResponse *mdns.Msg
	var gotRemote, gotLocal net.Addr
	var gotProtocol dnstapwire.SocketProtocol
	server.SetDnstapObserver(func(request, response *mdns.Msg, remote, local net.Addr, protocol dnstapwire.SocketProtocol, _ time.Duration) {
		gotRequest, gotResponse = request, response
		gotRemote, gotLocal, gotProtocol = remote, local, protocol
	})
	request := query("www.example.com", mdns.TypeA)
	writer := &captureDNSResponseWriter{network: "udp"}
	server.ServeDNS(writer, request)
	if gotRequest != request || gotResponse == nil || gotRemote == nil || gotLocal == nil || gotRemote.String() != writer.RemoteAddr().String() || gotLocal.String() != writer.LocalAddr().String() || gotProtocol != dnstapwire.SocketProtocol_UDP {
		t.Fatalf("dnstap observer exchange = request %p response %p remote %v local %v protocol %v", gotRequest, gotResponse, gotRemote, gotLocal, gotProtocol)
	}
}

func TestAnonymizeQueryClientIPUsesRequiredPrefixes(t *testing.T) {
	tests := map[string]string{
		"192.0.2.129":           "192.0.2.0/24",
		"2001:db8:1234:5678::1": "2001:db8:1234:5600::/56",
		"::ffff:192.0.2.129":    "192.0.2.0/24",
	}
	for input, want := range tests {
		if got := anonymizeQueryClientIP(input); got != want {
			t.Errorf("anonymizeQueryClientIP(%q) = %q, want %q", input, got, want)
		}
	}
	if got := anonymizeQueryClientIP("not-an-ip"); got != "" {
		t.Errorf("invalid client address = %q, want empty", got)
	}
}

func TestServeDNSCapsUDPResponsesToLegacyPayloadSize(t *testing.T) {
	records := make([]Record, 20)
	for index := range records {
		records[index] = Record{
			Name: "www", Type: "TXT", Class: "IN", TTL: 60,
			RData: fmt.Sprintf("%q", fmt.Sprintf("%03d%s", index, strings.Repeat("x", 180))), Healthy: true,
		}
	}
	writer := &captureDNSResponseWriter{network: "udp"}
	testAuthoritative(records...).ServeDNS(writer, query("www.example.com", mdns.TypeTXT))
	if writer.response == nil {
		t.Fatal("ServeDNS wrote no UDP response")
	}
	wire, err := writer.response.Pack()
	if err != nil {
		t.Fatalf("pack UDP response: %v", err)
	}
	if len(wire) > mdns.MinMsgSize || !writer.response.Truncated || len(writer.response.Answer) != 0 {
		t.Fatalf("legacy UDP response size/truncated/answers = %d/%v/%d, want <= %d, TC and no partial RRset", len(wire), writer.response.Truncated, len(writer.response.Answer), mdns.MinMsgSize)
	}
}

func TestServeDNSCapsEDNSUDPResponsesAtRFC9715Recommendation(t *testing.T) {
	records := make([]Record, 20)
	for index := range records {
		records[index] = Record{
			Name: "www", Type: "TXT", Class: "IN", TTL: 60,
			RData: fmt.Sprintf("%q", fmt.Sprintf("%03d%s", index, strings.Repeat("x", 180))), Healthy: true,
		}
	}
	request := query("www.example.com", mdns.TypeTXT)
	request.SetEdns0(4096, false)
	writer := &captureDNSResponseWriter{network: "udp"}
	testAuthoritative(records...).ServeDNS(writer, request)
	if writer.response == nil {
		t.Fatal("ServeDNS wrote no EDNS UDP response")
	}
	wire, err := writer.response.Pack()
	if err != nil {
		t.Fatalf("pack EDNS UDP response: %v", err)
	}
	if len(wire) > 1400 || !writer.response.Truncated || len(writer.response.Answer) != 0 {
		t.Fatalf("EDNS UDP response size/truncated/answers = %d/%v/%d, want <= 1400, TC and no partial RRset", len(wire), writer.response.Truncated, len(writer.response.Answer))
	}
}

func TestTruncateUDPResponseHonorsAdvertisedAndRecommendedSizes(t *testing.T) {
	tests := []struct {
		name     string
		advert   uint16
		wantSize int
	}{
		{name: "client limit", advert: 1024, wantSize: 1024},
		{name: "recommended maximum", advert: 4096, wantSize: maxDNSUDPPayloadSize},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := query("example.com", mdns.TypeTXT)
			request.SetEdns0(test.advert, false)
			response := new(mdns.Msg)
			response.SetReply(request)
			for index := range 30 {
				rr, err := mdns.NewRR(fmt.Sprintf("host%d.example.com. 60 IN TXT %q", index, strings.Repeat("x", 100)))
				if err != nil {
					t.Fatalf("create test TXT record: %v", err)
				}
				response.Answer = append(response.Answer, rr)
			}
			writer := &captureDNSResponseWriter{network: "udp"}
			truncateUDPResponse(writer, request, response)
			wire, err := response.Pack()
			if err != nil {
				t.Fatalf("pack truncated UDP response: %v", err)
			}
			if len(wire) > test.wantSize || !response.Truncated || len(response.Answer) == 0 || len(response.Answer) >= 30 {
				t.Fatalf("truncated response size/TC/answer-count = %d/%v/%d, want <= %d, TC and a partial set of complete RRsets", len(wire), response.Truncated, len(response.Answer), test.wantSize)
			}
		})
	}
}

func TestServeDNSTruncatesTSIGUDPResponseBeforeSigning(t *testing.T) {
	records := make([]Record, 20)
	for index := range records {
		records[index] = Record{
			Name: "www", Type: "TXT", Class: "IN", TTL: 60,
			RData: fmt.Sprintf("%q", fmt.Sprintf("%03d%s", index, strings.Repeat("x", 180))), Healthy: true,
		}
	}
	request := query("www.example.com", mdns.TypeTXT)
	request.SetTsig("client.example.", mdns.HmacSHA256, 300, time.Now().Unix())
	writer := &captureDNSResponseWriter{network: "udp"}
	testAuthoritative(records...).ServeDNS(writer, request)
	if writer.response == nil {
		t.Fatal("ServeDNS wrote no TSIG UDP response")
	}
	wire, err := writer.response.Pack()
	if err != nil {
		t.Fatalf("pack TSIG UDP response: %v", err)
	}
	if len(wire) > mdns.MinMsgSize || signedDNSResponseSize(writer.response, request.IsTsig()) > mdns.MinMsgSize || !writer.response.Truncated {
		t.Fatalf("TSIG UDP response size/signed-size/truncated = %d/%d/%v, want <= %d and TC", len(wire), signedDNSResponseSize(writer.response, request.IsTsig()), writer.response.Truncated, mdns.MinMsgSize)
	}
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

func TestSecondaryPreservesTransferredRRSIGForDOQuery(t *testing.T) {
	server := NewAuthoritativeWithSource(testZoneSource{
		zone:  Zone{ID: 4, Name: "example.com.", Kind: "secondary", Serial: 2026121601, SOATTL: 600, MinimumTTL: 300},
		found: true,
		records: []Record{
			{Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true},
			{Name: "www", Type: "RRSIG", Class: "IN", TTL: 120, RData: "A 13 3 120 20300101000000 20200101000000 12345 example.com. AQID", Healthy: true},
			{Name: "*.example.com", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.11", Healthy: true},
			{Name: "*.example.com", Type: "RRSIG", Class: "IN", TTL: 120, RData: "A 13 2 120 20300101000000 20200101000000 12346 example.com. AQID", Healthy: true},
			{Name: "a", Type: "NSEC", Class: "IN", TTL: 120, RData: "z.example.com. A RRSIG NSEC", Healthy: true},
			{Name: "a", Type: "RRSIG", Class: "IN", TTL: 120, RData: "NSEC 13 3 120 20300101000000 20200101000000 12345 example.com. AQID", Healthy: true},
		},
	})
	request := query("www.example.com", mdns.TypeA)
	request.SetEdns0(1232, true)
	response := server.Answer(context.Background(), request)
	if response.Rcode != mdns.RcodeSuccess {
		t.Fatalf("response rcode = %d, want NOERROR", response.Rcode)
	}
	if !sectionHasRRType(response.Answer, mdns.TypeRRSIG) {
		t.Fatalf("answer = %v, want the master's transferred RRSIG", response.Answer)
	}
	for _, rr := range response.Answer {
		if rr.Header().Rrtype == mdns.TypeRRSIG && rr.(*mdns.RRSIG).KeyTag != 12345 {
			t.Fatalf("signature = %v, want transferred key tag 12345", rr)
		}
	}
	wildcardRequest := query("shop.example.com", mdns.TypeA)
	wildcardRequest.SetEdns0(1232, true)
	wildcard := server.Answer(context.Background(), wildcardRequest)
	if wildcard.Rcode != mdns.RcodeSuccess || !sectionHasRRType(wildcard.Answer, mdns.TypeRRSIG) {
		t.Fatalf("wildcard answer = %v, want transferred wildcard signature", wildcard.Answer)
	}
	for _, rr := range wildcard.Answer {
		if rr.Header().Rrtype == mdns.TypeRRSIG && rr.(*mdns.RRSIG).KeyTag != 12346 {
			t.Fatalf("wildcard signature = %v, want transferred key tag 12346", rr)
		}
	}
}

func TestSecondaryNXDOMAINUsesTransferredNSECAndSignatures(t *testing.T) {
	server := NewAuthoritativeWithSource(testZoneSource{
		zone:  Zone{ID: 4, Name: "example.com.", Kind: "secondary", Serial: 2026121601, SOATTL: 600, MinimumTTL: 300},
		found: true,
		records: []Record{
			{Name: "a", Type: "A", TTL: 120, RData: "192.0.2.10", Healthy: true},
			{Name: "z", Type: "A", TTL: 120, RData: "192.0.2.20", Healthy: true},
			{Name: "a", Type: "NSEC", TTL: 120, RData: "z.example.com. A RRSIG NSEC", Healthy: true},
			{Name: "z", Type: "NSEC", TTL: 120, RData: "a.example.com. A RRSIG NSEC", Healthy: true},
			{Name: "a", Type: "RRSIG", TTL: 120, RData: "A 13 3 120 20300101000000 20200101000000 12345 example.com. AQID", Healthy: true},
			{Name: "z", Type: "RRSIG", TTL: 120, RData: "A 13 3 120 20300101000000 20200101000000 12345 example.com. AQID", Healthy: true},
			{Name: "a", Type: "RRSIG", TTL: 120, RData: "NSEC 13 3 120 20300101000000 20200101000000 12345 example.com. AQID", Healthy: true},
			{Name: "z", Type: "RRSIG", TTL: 120, RData: "NSEC 13 3 120 20300101000000 20200101000000 12345 example.com. AQID", Healthy: true},
			{Name: "example.com", Type: "RRSIG", TTL: 120, RData: "SOA 13 2 120 20300101000000 20200101000000 12345 example.com. AQID", Healthy: true},
		},
	})
	request := query("missing.example.com", mdns.TypeA)
	request.SetEdns0(1232, true)
	response := server.Answer(context.Background(), request)
	if response.Rcode != mdns.RcodeNameError || !sectionHasRRType(response.Ns, mdns.TypeNSEC) || !sectionHasRRType(response.Ns, mdns.TypeRRSIG) {
		t.Fatalf("secondary negative response = %#v, want NXDOMAIN with transferred NSEC and RRSIG proofs", response)
	}
}

func TestSecondaryNXDOMAINUsesTransferredNSEC3ParametersAndSignatures(t *testing.T) {
	zone := Zone{ID: 4, Name: "example.com.", Kind: "secondary", Serial: 2026121601, SOATTL: 600, MinimumTTL: 300}
	base := []Record{
		{Name: "a", Type: "A", TTL: 120, RData: "192.0.2.10", Healthy: true},
		{Name: "z", Type: "A", TTL: 120, RData: "192.0.2.20", Healthy: true},
	}
	parsed, err := usableRecords(base, zone.Name)
	if err != nil {
		t.Fatal(err)
	}
	chain, _, err := nsec3Chain(parsed, zone)
	if err != nil {
		t.Fatal(err)
	}
	for _, proof := range chain {
		fields := strings.Fields(proof.String())
		base = append(base,
			Record{Name: proof.Hdr.Name, Type: "NSEC3", Class: "IN", TTL: proof.Hdr.Ttl, RData: strings.Join(fields[4:], " "), Healthy: true},
			Record{Name: proof.Hdr.Name, Type: "RRSIG", Class: "IN", TTL: proof.Hdr.Ttl, RData: "NSEC3 13 3 120 20300101000000 20200101000000 12345 example.com. AQID", Healthy: true},
		)
	}
	server := NewAuthoritativeWithSource(testZoneSource{zone: zone, found: true, records: base})
	request := query("missing.example.com", mdns.TypeA)
	request.SetEdns0(1232, true)
	response := server.Answer(context.Background(), request)
	if response.Rcode != mdns.RcodeNameError || !sectionHasRRType(response.Ns, mdns.TypeNSEC3) || !sectionHasRRType(response.Ns, mdns.TypeRRSIG) {
		t.Fatalf("secondary negative response = %#v, want NXDOMAIN with transferred NSEC3 and RRSIG proofs", response)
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
	} else if response.Ns[0].Header().Ttl != 300 {
		t.Errorf("negative SOA TTL = %d, want min(RR TTL 600, MINIMUM 300)", response.Ns[0].Header().Ttl)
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
	if !ok || soa.Serial != 2026112401 || soa.Hdr.Ttl != 600 || soa.Minttl != 300 {
		t.Errorf("SOA = %#v, want stored serial, RR TTL 600, and MINIMUM 300", response.Answer[0])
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

func TestAnswerRefusesNonAuthoritativeAndSingleMessageTransfer(t *testing.T) {
	missing := NewAuthoritativeWithSource(testZoneSource{})
	if got := missing.Answer(context.Background(), query("outside.example", mdns.TypeA)).Rcode; got != mdns.RcodeRefused {
		t.Errorf("unserved zone rcode = %d, want REFUSED", got)
	}
	if got := testAuthoritative().Answer(context.Background(), query("example.com", mdns.TypeAXFR)).Rcode; got != mdns.RcodeRefused {
		t.Errorf("single-message AXFR rcode = %d, want REFUSED", got)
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
