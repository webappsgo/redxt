package dns

import (
	"context"
	"crypto"
	"fmt"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestAnswerSignsDNSSECEnabledPositiveAnswersWhenDOIsSet(t *testing.T) {
	public, signer := dnssecSigningFixture(t)
	server := NewAuthoritativeWithSource(testZoneSource{
		zone:    Zone{ID: 4, Name: "example.com.", Kind: "primary", DefaultTTL: 3600, DNSSECEnabled: true},
		found:   true,
		records: []Record{{Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}},
	})
	server.SetDNSSECKeySource(func(context.Context, Zone) ([]SigningKey, error) {
		return []SigningKey{{Public: public, Private: signer, Role: "zsk"}}, nil
	})

	request := query("www.example.com", mdns.TypeA)
	opt := &mdns.OPT{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeOPT}}
	opt.SetDo(true)
	request.Extra = append(request.Extra, opt)
	response := server.Answer(context.Background(), request)
	if response.Rcode != mdns.RcodeSuccess {
		t.Fatalf("Answer() rcode = %d, want success", response.Rcode)
	}
	var signatures []*mdns.RRSIG
	var rrset []mdns.RR
	for _, rr := range response.Answer {
		if signature, ok := rr.(*mdns.RRSIG); ok {
			signatures = append(signatures, signature)
		} else {
			rrset = append(rrset, rr)
		}
	}
	if len(signatures) != 1 || len(rrset) != 1 {
		t.Fatalf("answer has %d signatures and %d data records, want one each", len(signatures), len(rrset))
	}
	if err := signatures[0].Verify(public, rrset); err != nil {
		t.Fatalf("DNSSEC signature verification failed: %v", err)
	}
	if signatures[0].Expiration <= uint32(time.Now().Unix()) {
		t.Fatal("DNSSEC signature is already expired")
	}

	dnskeyResponse := server.Answer(context.Background(), query("example.com", mdns.TypeDNSKEY))
	if dnskeyResponse.Rcode != mdns.RcodeSuccess || len(dnskeyResponse.Answer) != 1 || dnskeyResponse.Answer[0].Header().Rrtype != mdns.TypeDNSKEY {
		t.Fatalf("DNSKEY response = %#v, want the published DNSKEY", dnskeyResponse.Answer)
	}
}

func TestAnswerSignsWildcardFromOriginalOwner(t *testing.T) {
	public, signer := dnssecSigningFixture(t)
	server := NewAuthoritativeWithSource(testZoneSource{
		zone:    Zone{ID: 4, Name: "example.com.", Kind: "primary", DefaultTTL: 3600, DNSSECEnabled: true, NSEC3: true},
		found:   true,
		records: []Record{{Name: "*.example.com", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}},
	})
	server.SetDNSSECKeySource(func(context.Context, Zone) ([]SigningKey, error) {
		return []SigningKey{{Public: public, Private: signer, Role: "zsk"}}, nil
	})
	request := query("shop.example.com", mdns.TypeA)
	opt := &mdns.OPT{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeOPT}}
	opt.SetDo(true)
	request.Extra = append(request.Extra, opt)
	response := server.Answer(context.Background(), request)
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 2 {
		t.Fatalf("wildcard answer = %#v, want data and RRSIG", response.Answer)
	}
	data, ok := response.Answer[0].(*mdns.A)
	if !ok || data.Hdr.Name != "shop.example.com." {
		t.Fatalf("wildcard data = %#v, want synthesized queried owner", response.Answer[0])
	}
	signature, ok := response.Answer[1].(*mdns.RRSIG)
	if !ok || signature.Hdr.Name != "shop.example.com." || signature.Labels != 2 {
		t.Fatalf("wildcard RRSIG = %#v, want queried owner and original wildcard label count", response.Answer[1])
	}
	if err := signature.Verify(public, []mdns.RR{data}); err != nil {
		t.Fatalf("wildcard RRSIG does not verify against synthesized answer: %v", err)
	}
	if !hasRecordType(response.Ns, mdns.TypeNSEC3) {
		t.Fatalf("wildcard authority section = %v, want next-closer NSEC3 proof", response.Ns)
	}
	verifyDNSSECSection(t, public, response.Ns)
}

func TestAnswerRRSIGQueryReturnsGeneratedSignatures(t *testing.T) {
	public, signer := dnssecSigningFixture(t)
	server := NewAuthoritativeWithSource(testZoneSource{
		zone:    Zone{ID: 4, Name: "example.com.", Kind: "primary", DefaultTTL: 3600, DNSSECEnabled: true},
		found:   true,
		records: []Record{{Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}},
	})
	server.SetDNSSECKeySource(func(context.Context, Zone) ([]SigningKey, error) {
		return []SigningKey{{Public: public, Private: signer, Role: "zsk"}}, nil
	})
	response := server.Answer(context.Background(), query("www.example.com", mdns.TypeRRSIG))
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 1 {
		t.Fatalf("RRSIG answer = %#v, want one generated signature", response.Answer)
	}
	signature, ok := response.Answer[0].(*mdns.RRSIG)
	if !ok || signature.TypeCovered != mdns.TypeA {
		t.Fatalf("RRSIG response record = %#v, want RRSIG covering A", response.Answer[0])
	}
	data, err := mdns.NewRR("www.example.com. 120 IN A 192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	if err := signature.Verify(public, []mdns.RR{data}); err != nil {
		t.Fatalf("returned RRSIG does not verify: %v", err)
	}
}

func dnssecSigningFixture(t *testing.T) (*mdns.DNSKEY, crypto.Signer) {
	t.Helper()
	public := &mdns.DNSKEY{
		Hdr:   mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET, Ttl: 3600},
		Flags: mdns.ZONE, Protocol: 3, Algorithm: mdns.ECDSAP256SHA256,
	}
	private, err := public.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := private.(crypto.Signer)
	if !ok {
		t.Fatalf("generated private key has type %T, want crypto.Signer", private)
	}
	return public, signer
}

func TestAnswerDoesNotAddSignaturesWithoutDO(t *testing.T) {
	server := testAuthoritative(Record{
		Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true,
	})
	server.source = testZoneSource{
		zone:    Zone{ID: 4, Name: "example.com.", Kind: "primary", DefaultTTL: 3600, DNSSECEnabled: true},
		found:   true,
		records: []Record{{Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}},
	}
	response := server.Answer(context.Background(), query("www.example.com", mdns.TypeA))
	for _, rr := range response.Answer {
		if rr.Header().Rrtype == mdns.TypeRRSIG {
			t.Fatal("answer included an RRSIG without the DO bit")
		}
	}
}

func TestAnswerFailsClosedWhenDNSSECKeyIsUnavailable(t *testing.T) {
	server := NewAuthoritativeWithSource(testZoneSource{
		zone:  Zone{ID: 4, Name: "example.com.", Kind: "primary", DefaultTTL: 3600, DNSSECEnabled: true, NSEC3: true},
		found: true,
	})
	server.SetDNSSECKeySource(func(context.Context, Zone) ([]SigningKey, error) {
		return nil, nil
	})
	request := query("missing.example.com", mdns.TypeA)
	opt := &mdns.OPT{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeOPT}}
	opt.SetDo(true)
	request.Extra = append(request.Extra, opt)
	response := server.Answer(context.Background(), request)
	if response.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("negative DNSSEC response rcode = %d, want SERVFAIL without a signing key", response.Rcode)
	}
}

func TestAnswerSignsNSEC3NXDOMAINProof(t *testing.T) {
	server, public := dnssecNSEC3Fixture(t, []Record{{Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}})
	response := dnssecQuery(server, "missing.example.com", mdns.TypeA)
	if response.Rcode != mdns.RcodeNameError || len(response.Answer) != 0 {
		t.Fatalf("NXDOMAIN response = rcode %d, answer %v", response.Rcode, response.Answer)
	}
	if !hasRecordType(response.Ns, mdns.TypeSOA) || !hasRecordType(response.Ns, mdns.TypeNSEC3) {
		t.Fatalf("NXDOMAIN authority section = %v, want SOA and NSEC3 proofs", response.Ns)
	}
	verifyDNSSECSection(t, public, response.Ns)
}

func TestAnswerSignsNSECModeNXDOMAINAndNODATAProofs(t *testing.T) {
	server, public := dnssecNSECFixture(t, []Record{{Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}})
	for _, test := range []struct {
		name  string
		type_ uint16
		rcode int
	}{
		{name: "missing.example.com", type_: mdns.TypeA, rcode: mdns.RcodeNameError},
		{name: "www.example.com", type_: mdns.TypeAAAA, rcode: mdns.RcodeSuccess},
	} {
		response := dnssecQuery(server, test.name, test.type_)
		if response.Rcode != test.rcode || !hasRecordType(response.Ns, mdns.TypeSOA) || !hasRecordType(response.Ns, mdns.TypeNSEC) {
			t.Fatalf("NSEC response for %s type %d = rcode %d, authority %v", test.name, test.type_, response.Rcode, response.Ns)
		}
		verifyDNSSECSection(t, public, response.Ns)
	}
}

func TestAnswerPublishesAndSignsCDSAndCDNSKEY(t *testing.T) {
	server, public := dnssecNSECFixture(t, nil)
	cdsResponse := dnssecQuery(server, "example.com", mdns.TypeCDS)
	if cdsResponse.Rcode != mdns.RcodeSuccess || len(cdsResponse.Answer) != 2 {
		t.Fatalf("CDS response = %v, want CDS and RRSIG", cdsResponse.Answer)
	}
	cds, ok := cdsResponse.Answer[0].(*mdns.CDS)
	if !ok || cds.DigestType != mdns.SHA256 || cds.KeyTag != public.KeyTag() || cds.Algorithm != public.Algorithm {
		t.Fatalf("CDS record = %#v, want SHA-256 DS for published CSK", cdsResponse.Answer[0])
	}
	if expected := public.ToDS(mdns.SHA256); expected == nil || cds.Digest != expected.Digest {
		t.Fatalf("CDS digest = %q, want %q", cds.Digest, expected.Digest)
	}
	verifyDNSSECSection(t, public, cdsResponse.Answer)

	cdnskeyResponse := dnssecQuery(server, "example.com", mdns.TypeCDNSKEY)
	if cdnskeyResponse.Rcode != mdns.RcodeSuccess || len(cdnskeyResponse.Answer) != 2 {
		t.Fatalf("CDNSKEY response = %v, want CDNSKEY and RRSIG", cdnskeyResponse.Answer)
	}
	cdnskey, ok := cdnskeyResponse.Answer[0].(*mdns.CDNSKEY)
	if !ok || cdnskey.PublicKey != public.PublicKey || cdnskey.Algorithm != public.Algorithm || cdnskey.Flags != public.Flags {
		t.Fatalf("CDNSKEY record = %#v, want published CSK material", cdnskeyResponse.Answer[0])
	}
	verifyDNSSECSection(t, public, cdnskeyResponse.Answer)
}

func TestAnswerPublishesAndSignsNSECRecords(t *testing.T) {
	records := []Record{{Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}}
	server, public := dnssecNSECFixture(t, records)
	parsed, err := usableRecords(records, "example.com.")
	if err != nil {
		t.Fatal(err)
	}
	chain, typeBitmaps, err := nsecChain(parsed, Zone{Name: "example.com.", DefaultTTL: 3600})
	if err != nil || len(chain) == 0 {
		t.Fatalf("nsecChain() = %v, %v", chain, err)
	}
	for _, rrType := range []uint16{mdns.TypeCDS, mdns.TypeCDNSKEY} {
		found := false
		for _, gotType := range typeBitmaps["example.com."] {
			if gotType == rrType {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("apex NSEC bitmap %v omits published type %d", typeBitmaps["example.com."], rrType)
		}
	}
	for _, record := range chain {
		seen := make(map[uint16]struct{}, len(record.TypeBitMap))
		for _, rrType := range record.TypeBitMap {
			if _, exists := seen[rrType]; exists {
				t.Fatalf("NSEC bitmap for %s repeats type %d: %v", record.Hdr.Name, rrType, record.TypeBitMap)
			}
			seen[rrType] = struct{}{}
		}
	}
	response := dnssecQuery(server, chain[0].Hdr.Name, mdns.TypeNSEC)
	if response.Rcode != mdns.RcodeSuccess || !hasRecordType(response.Answer, mdns.TypeNSEC) {
		t.Fatalf("NSEC query response = rcode %d, answer %v", response.Rcode, response.Answer)
	}
	verifyDNSSECSection(t, public, response.Answer)
	wire, err := response.Pack()
	if err != nil {
		t.Fatalf("pack NSEC response: %v", err)
	}
	decoded := new(mdns.Msg)
	if err := decoded.Unpack(wire); err != nil {
		t.Fatalf("unpack NSEC response: %v", err)
	}
	if !hasRecordType(decoded.Answer, mdns.TypeNSEC) {
		t.Fatalf("unpacked NSEC response = %v", decoded.Answer)
	}
}

func TestAnswerSignsNSECModeWildcardProof(t *testing.T) {
	server, public := dnssecNSECFixture(t, []Record{{Name: "*.example.com", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}})
	response := dnssecQuery(server, "shop.example.com", mdns.TypeA)
	if response.Rcode != mdns.RcodeSuccess || !hasRecordType(response.Ns, mdns.TypeNSEC) {
		t.Fatalf("NSEC wildcard response = rcode %d, authority %v", response.Rcode, response.Ns)
	}
	verifyDNSSECSection(t, public, response.Ns)
}

func TestAnswerSignsNSEC3NODATAProof(t *testing.T) {
	server, public := dnssecNSEC3Fixture(t, []Record{{Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}})
	response := dnssecQuery(server, "www.example.com", mdns.TypeAAAA)
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 0 {
		t.Fatalf("NODATA response = rcode %d, answer %v", response.Rcode, response.Answer)
	}
	if !hasRecordType(response.Ns, mdns.TypeSOA) || !hasRecordType(response.Ns, mdns.TypeNSEC3) {
		t.Fatalf("NODATA authority section = %v, want SOA and NSEC3 proofs", response.Ns)
	}
	verifyDNSSECSection(t, public, response.Ns)
}

func TestAnswerRRSIGQueryIncludesNSEC3ProofForMissingName(t *testing.T) {
	server, public := dnssecNSEC3Fixture(t, []Record{{Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}})
	response := server.Answer(context.Background(), query("missing.example.com", mdns.TypeRRSIG))
	if response.Rcode != mdns.RcodeNameError || len(response.Answer) != 0 || !hasRecordType(response.Ns, mdns.TypeNSEC3) {
		t.Fatalf("RRSIG NXDOMAIN response = rcode %d, answer %v, authority %v", response.Rcode, response.Answer, response.Ns)
	}
	verifyDNSSECSection(t, public, response.Ns)
}

func TestAnswerPublishesAndSignsNSEC3Parameters(t *testing.T) {
	server, public := dnssecNSEC3Fixture(t, nil)
	response := dnssecQuery(server, "example.com", mdns.TypeNSEC3PARAM)
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 2 {
		t.Fatalf("NSEC3PARAM response = %v, want parameter and signature", response.Answer)
	}
	parameter, ok := response.Answer[0].(*mdns.NSEC3PARAM)
	if !ok || parameter.Hash != mdns.SHA1 || parameter.Flags != 0 || parameter.Iterations != 0 || parameter.Salt != "" {
		t.Fatalf("NSEC3 parameters = %#v, want RFC 9276 SHA-1/0/empty-salt values", response.Answer[0])
	}
	verifyDNSSECSection(t, public, response.Answer)
}

func TestAnswerPublishesAndSignsNSEC3Records(t *testing.T) {
	records := []Record{{Name: "www", Type: "A", Class: "IN", TTL: 120, RData: "192.0.2.10", Healthy: true}}
	server, public := dnssecNSEC3Fixture(t, records)
	parsed, err := usableRecords(records, "example.com.")
	if err != nil {
		t.Fatal(err)
	}
	chain, _, err := nsec3Chain(parsed, Zone{Name: "example.com.", DefaultTTL: 3600, NSEC3: true})
	if err != nil || len(chain) == 0 {
		t.Fatalf("nsec3Chain() = %v, %v", chain, err)
	}
	response := dnssecQuery(server, chain[0].Hdr.Name, mdns.TypeNSEC3)
	if response.Rcode != mdns.RcodeSuccess || len(response.Answer) != 2 || !hasRecordType(response.Answer, mdns.TypeNSEC3) {
		t.Fatalf("NSEC3 response = %v, want one NSEC3 RR and its signature", response.Answer)
	}
	verifyDNSSECSection(t, public, response.Answer)
	wire, err := response.Pack()
	if err != nil {
		t.Fatalf("pack NSEC3 response: %v", err)
	}
	decoded := new(mdns.Msg)
	if err := decoded.Unpack(wire); err != nil {
		t.Fatalf("unpack NSEC3 response: %v", err)
	}
	if !hasRecordType(decoded.Answer, mdns.TypeNSEC3) {
		t.Fatalf("unpacked NSEC3 response = %v", decoded.Answer)
	}
}

func dnssecNSEC3Fixture(t *testing.T, records []Record) (*Authoritative, *mdns.DNSKEY) {
	t.Helper()
	public, signer := dnssecSigningFixture(t)
	server := NewAuthoritativeWithSource(testZoneSource{
		zone:  Zone{ID: 4, Name: "example.com.", Kind: "primary", DefaultTTL: 3600, DNSSECEnabled: true, NSEC3: true},
		found: true, records: records,
	})
	server.SetDNSSECKeySource(func(context.Context, Zone) ([]SigningKey, error) {
		return []SigningKey{{Public: public, Private: signer, Role: "csk"}}, nil
	})
	return server, public
}

func dnssecNSECFixture(t *testing.T, records []Record) (*Authoritative, *mdns.DNSKEY) {
	t.Helper()
	public, signer := dnssecSigningFixture(t)
	server := NewAuthoritativeWithSource(testZoneSource{
		zone:  Zone{ID: 4, Name: "example.com.", Kind: "primary", DefaultTTL: 3600, DNSSECEnabled: true},
		found: true, records: records,
	})
	server.SetDNSSECKeySource(func(context.Context, Zone) ([]SigningKey, error) {
		return []SigningKey{{Public: public, Private: signer, Role: "csk"}}, nil
	})
	return server, public
}

func dnssecQuery(server *Authoritative, name string, qtype uint16) *mdns.Msg {
	request := query(name, qtype)
	opt := &mdns.OPT{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeOPT}}
	opt.SetDo(true)
	request.Extra = append(request.Extra, opt)
	return server.Answer(context.Background(), request)
}

func hasRecordType(records []mdns.RR, rrType uint16) bool {
	for _, rr := range records {
		if rr.Header().Rrtype == rrType {
			return true
		}
	}
	return false
}

func verifyDNSSECSection(t *testing.T, public *mdns.DNSKEY, records []mdns.RR) {
	t.Helper()
	verified := make(map[string]bool)
	for _, signatureRR := range records {
		signature, ok := signatureRR.(*mdns.RRSIG)
		if !ok {
			continue
		}
		var rrset []mdns.RR
		for _, rr := range records {
			if rr.Header().Rrtype == signature.TypeCovered && strings.EqualFold(rr.Header().Name, signature.Hdr.Name) {
				rrset = append(rrset, rr)
			}
		}
		if err := signature.Verify(public, rrset); err != nil {
			t.Fatalf("RRSIG for %s type %d does not verify: %v", signature.Hdr.Name, signature.TypeCovered, err)
		}
		verified[fmt.Sprintf("%s/%d", strings.ToLower(signature.Hdr.Name), signature.TypeCovered)] = true
	}
	for _, rr := range records {
		if rr.Header().Rrtype == mdns.TypeRRSIG {
			continue
		}
		key := fmt.Sprintf("%s/%d", strings.ToLower(rr.Header().Name), rr.Header().Rrtype)
		if !verified[key] {
			t.Errorf("RRset %s has no verified signature", key)
		}
	}
}
