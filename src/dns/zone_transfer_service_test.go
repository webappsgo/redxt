package dns

import (
	"context"
	"encoding/base64"
	"net"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDo53ServesTSIGAuthorizedTCPAXFR(t *testing.T) {
	port := reserveDo53Port(t)
	const keyName = "transfer.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("zone transfer test secret"))
	server := testAuthoritative(Record{
		Name: "www", Type: "A", Class: "IN", TTL: 120,
		RData: "192.0.2.40", Healthy: true,
	})
	server.SetZoneTransferAuthorizer(func(_ context.Context, gotKey, gotZone string) (bool, error) {
		return gotKey == keyName && gotZone == "example.com.", nil
	})
	auditEvents := make(chan string, 2)
	server.SetZoneTransferAuditHandler(func(_, gotKey, gotZone, outcome string) {
		auditEvents <- gotKey + "|" + gotZone + "|" + outcome
	})
	provider := NewDynamicTSIGProvider(func(gotName string) (TSIGCredential, error) {
		return TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	service, err := StartDo53("127.0.0.1", port, server.Handler(), provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	request := new(mdns.Msg)
	request.SetQuestion("example.com.", mdns.TypeAXFR)
	request.SetTsig(keyName, mdns.HmacSHA256, 300, time.Now().Unix())
	transfer := &mdns.Transfer{TsigSecret: map[string]string{keyName: secret}}
	envelopes, err := transfer.In(request, address)
	if err != nil {
		t.Fatal(err)
	}
	var records []mdns.RR
	for envelope := range envelopes {
		if envelope.Error != nil {
			t.Fatalf("AXFR failed: %v", envelope.Error)
		}
		records = append(records, envelope.RR...)
	}
	if len(records) != 3 {
		t.Fatalf("AXFR returned %d records, want opening SOA, A, and closing SOA: %v", len(records), records)
	}
	if records[0].Header().Rrtype != mdns.TypeSOA || records[len(records)-1].Header().Rrtype != mdns.TypeSOA {
		t.Fatalf("AXFR SOA boundaries = %v ... %v, want SOA", records[0], records[len(records)-1])
	}
	if records[1].Header().Rrtype != mdns.TypeA {
		t.Fatalf("AXFR middle record = %v, want A record", records[1])
	}
	if outcome := <-auditEvents; outcome != keyName+"|example.com.|completed" {
		t.Fatalf("transfer audit event = %q, want completed authorized transfer", outcome)
	}
	const deniedKey = "ungranted.example.test."
	deniedRequest := new(mdns.Msg)
	deniedRequest.SetQuestion("example.com.", mdns.TypeAXFR)
	deniedRequest.SetTsig(deniedKey, mdns.HmacSHA256, 300, time.Now().Unix())
	client := &mdns.Client{Net: "tcp", Timeout: time.Second, TsigSecret: map[string]string{deniedKey: secret}}
	response, _, err := client.Exchange(deniedRequest, address)
	if err != nil {
		t.Fatal(err)
	}
	if response.Rcode != mdns.RcodeRefused || response.IsTsig() == nil {
		t.Fatalf("unauthorized transfer response = rcode %d TSIG %v, want signed REFUSED", response.Rcode, response.IsTsig())
	}
	if outcome := <-auditEvents; outcome != deniedKey+"|example.com.|denied" {
		t.Fatalf("transfer audit event = %q, want denied transfer", outcome)
	}
}

func TestDo53ServesAXFRForExplicitSourceAddressACL(t *testing.T) {
	port := reserveDo53Port(t)
	server := testAuthoritative(Record{
		Name: "www", Type: "A", Class: "IN", TTL: 120,
		RData: "192.0.2.40", Healthy: true,
	})
	server.SetZoneTransferPeerAuthorizer(func(_ context.Context, keyName, zoneName, peerIP string) (bool, error) {
		return keyName == "" && zoneName == "example.com." && peerIP == "127.0.0.1", nil
	})
	service, err := StartDo53("127.0.0.1", port, server.Handler(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	request := new(mdns.Msg)
	request.SetQuestion("example.com.", mdns.TypeAXFR)
	envelopes, err := (&mdns.Transfer{}).In(request, address)
	if err != nil {
		t.Fatalf("start unsigned AXFR: %v", err)
	}
	var records []mdns.RR
	for envelope := range envelopes {
		if envelope.Error != nil {
			t.Fatalf("unsigned ACL AXFR failed: %v", envelope.Error)
		}
		records = append(records, envelope.RR...)
	}
	if len(records) != 3 || records[0].Header().Rrtype != mdns.TypeSOA || records[2].Header().Rrtype != mdns.TypeSOA {
		t.Fatalf("unsigned ACL AXFR records = %v, want SOA/A/SOA", records)
	}
}

func TestDo53ServesIXFRFromMatchingZoneVersion(t *testing.T) {
	port := reserveDo53Port(t)
	const keyName = "transfer.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("zone transfer test secret"))
	source := testZoneSource{
		zone: Zone{
			ID: 4, Name: "example.com.", Kind: "primary", Serial: 2026112401,
			MName: "ns1.example.com.", RName: "hostmaster.example.com.",
			Refresh: 3600, Retry: 900, Expire: 1209600, MinimumTTL: 300,
			SOATTL: 600, DefaultTTL: 3600,
		},
		found: true,
		records: []Record{{
			Name: "www", Type: "A", Class: "IN", TTL: 120,
			RData: "192.0.2.40", Healthy: true,
		}},
		history: `$ORIGIN example.com.
$TTL 3600
example.com. 600 IN SOA ns1.example.com. hostmaster.example.com. 2026112400 3600 900 1209600 300
old 120 IN A 192.0.2.39
`,
		historyFound: true,
	}
	server := NewAuthoritativeWithSource(source)
	server.SetZoneTransferAuthorizer(func(_ context.Context, gotKey, gotZone string) (bool, error) {
		return gotKey == keyName && gotZone == "example.com.", nil
	})
	provider := NewDynamicTSIGProvider(func(string) (TSIGCredential, error) {
		return TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	service, err := StartDo53("127.0.0.1", port, server.Handler(), provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	request := new(mdns.Msg)
	request.SetQuestion("example.com.", mdns.TypeIXFR)
	request.Ns = []mdns.RR{&mdns.SOA{
		Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 600},
		Ns:  "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 2026112400,
		Refresh: 3600, Retry: 900, Expire: 1209600, Minttl: 300,
	}}
	request.SetTsig(keyName, mdns.HmacSHA256, 300, time.Now().Unix())
	transfer := &mdns.Transfer{TsigSecret: map[string]string{keyName: secret}}
	envelopes, err := transfer.In(request, address)
	if err != nil {
		t.Fatal(err)
	}
	var records []mdns.RR
	for envelope := range envelopes {
		if envelope.Error != nil {
			t.Fatalf("IXFR failed: %v", envelope.Error)
		}
		records = append(records, envelope.RR...)
	}
	if len(records) != 6 {
		t.Fatalf("IXFR returned %d records, want current SOA, delete delta, add delta, and final SOA: %v", len(records), records)
	}
	soaSerials := []uint32{2026112401, 2026112400, 2026112401, 2026112401}
	var gotSerials []uint32
	for _, record := range records {
		if soa, ok := record.(*mdns.SOA); ok {
			gotSerials = append(gotSerials, soa.Serial)
		}
	}
	if len(gotSerials) != len(soaSerials) {
		t.Fatalf("IXFR SOA serial sequence = %v, want %v", gotSerials, soaSerials)
	}
	for i := range soaSerials {
		if gotSerials[i] != soaSerials[i] {
			t.Fatalf("IXFR SOA serial sequence = %v, want %v", gotSerials, soaSerials)
		}
	}
	if got := records[2].String(); got != "old.example.com.\t120\tIN\tA\t192.0.2.39" {
		t.Fatalf("IXFR deletion = %q, want old address", got)
	}
	if got := records[4].String(); got != "www.example.com.\t120\tIN\tA\t192.0.2.40" {
		t.Fatalf("IXFR addition = %q, want current address", got)
	}
}

func TestDo53FallsBackToAXFRWhenIXFRHistoryIsUnavailable(t *testing.T) {
	port := reserveDo53Port(t)
	const keyName = "transfer.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("zone transfer test secret"))
	server := testAuthoritative(Record{
		Name: "www", Type: "A", Class: "IN", TTL: 120,
		RData: "192.0.2.40", Healthy: true,
	})
	server.SetZoneTransferAuthorizer(func(_ context.Context, gotKey, gotZone string) (bool, error) {
		return gotKey == keyName && gotZone == "example.com.", nil
	})
	provider := NewDynamicTSIGProvider(func(string) (TSIGCredential, error) {
		return TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	service, err := StartDo53("127.0.0.1", port, server.Handler(), provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	request := new(mdns.Msg)
	request.SetQuestion("example.com.", mdns.TypeIXFR)
	request.Ns = []mdns.RR{&mdns.SOA{
		Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 600},
		Ns:  "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 2026112300,
		Refresh: 3600, Retry: 900, Expire: 1209600, Minttl: 300,
	}}
	request.SetTsig(keyName, mdns.HmacSHA256, 300, time.Now().Unix())
	transfer := &mdns.Transfer{TsigSecret: map[string]string{keyName: secret}}
	envelopes, err := transfer.In(request, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	var records []mdns.RR
	for envelope := range envelopes {
		if envelope.Error != nil {
			t.Fatalf("IXFR AXFR fallback failed: %v", envelope.Error)
		}
		records = append(records, envelope.RR...)
	}
	if len(records) != 3 || records[0].Header().Rrtype != mdns.TypeSOA || records[2].Header().Rrtype != mdns.TypeSOA {
		t.Fatalf("missing-history IXFR response = %v, want complete AXFR stream", records)
	}
}

func TestDo53ReturnsOnlyCurrentSOAForUpToDateIXFR(t *testing.T) {
	port := reserveDo53Port(t)
	const keyName = "transfer.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("zone transfer test secret"))
	server := testAuthoritative()
	server.SetZoneTransferAuthorizer(func(_ context.Context, gotKey, gotZone string) (bool, error) {
		return gotKey == keyName && gotZone == "example.com.", nil
	})
	provider := NewDynamicTSIGProvider(func(string) (TSIGCredential, error) {
		return TSIGCredential{Algorithm: mdns.HmacSHA256, Secret: secret}, nil
	})
	service, err := StartDo53("127.0.0.1", port, server.Handler(), provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Shutdown() })
	request := new(mdns.Msg)
	request.SetQuestion("example.com.", mdns.TypeIXFR)
	request.Ns = []mdns.RR{&mdns.SOA{
		Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 600},
		Ns:  "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 2026112401,
		Refresh: 3600, Retry: 900, Expire: 1209600, Minttl: 300,
	}}
	request.SetTsig(keyName, mdns.HmacSHA256, 300, time.Now().Unix())
	transfer := &mdns.Transfer{TsigSecret: map[string]string{keyName: secret}}
	envelopes, err := transfer.In(request, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	var records []mdns.RR
	for envelope := range envelopes {
		if envelope.Error != nil {
			t.Fatalf("up-to-date IXFR failed: %v", envelope.Error)
		}
		records = append(records, envelope.RR...)
	}
	if len(records) != 1 {
		t.Fatalf("up-to-date IXFR returned %d records, want only SOA: %v", len(records), records)
	}
	soa, ok := records[0].(*mdns.SOA)
	if !ok || soa.Serial != 2026112401 {
		t.Fatalf("up-to-date IXFR answer = %v, want SOA serial 2026112401", records[0])
	}
}
