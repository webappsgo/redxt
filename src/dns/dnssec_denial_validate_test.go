package dns

import (
	"errors"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestValidateNSECNODATAProof(t *testing.T) {
	key, signer := dnssecValidationKey(t, "example.")
	proof := mustDNSSECProofRR(t, "host.example. 300 IN NSEC next.example. A RRSIG NSEC")
	now := time.Now().UTC().Truncate(time.Second)
	signature := dnssecValidationSignature(t, signer, key, []mdns.RR{proof}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := ValidateDenialProof("example.", "host.example.", mdns.TypeAAAA, mdns.RcodeSuccess, []mdns.RR{proof}, []*mdns.RRSIG{signature}, []*mdns.DNSKEY{key}, now); err != nil {
		t.Fatalf("valid NSEC NODATA proof error = %v", err)
	}
	if err := ValidateDenialProof("example.", "host.example.", mdns.TypeA, mdns.RcodeSuccess, []mdns.RR{proof}, []*mdns.RRSIG{signature}, []*mdns.DNSKEY{key}, now); !errors.Is(err, ErrDNSSECDenial) {
		t.Fatalf("NSEC proof containing the queried type error = %v, want invalid denial", err)
	}
	if err := ValidateDenialProof("example.", "host.example.", mdns.TypeAAAA, mdns.RcodeSuccess, []mdns.RR{proof}, nil, []*mdns.DNSKEY{key}, now); !errors.Is(err, ErrDNSSECBogus) {
		t.Fatalf("unsigned NSEC proof error = %v, want DNSSEC bogus", err)
	}
}

func TestValidateNSECNameErrorRequiresClosestEncloserAndBothCoverProofs(t *testing.T) {
	key, signer := dnssecValidationKey(t, "example.")
	proof := []mdns.RR{
		mustDNSSECProofRR(t, "example. 300 IN NSEC a.example. NS SOA RRSIG NSEC DNSKEY"),
		mustDNSSECProofRR(t, "a.example. 300 IN NSEC z.example. A RRSIG NSEC"),
		mustDNSSECProofRR(t, "z.example. 300 IN NSEC example. A RRSIG NSEC"),
	}
	now := time.Now().UTC().Truncate(time.Second)
	signatures := make([]*mdns.RRSIG, 0, len(proof))
	for _, record := range proof {
		signatures = append(signatures, dnssecValidationSignature(t, signer, key, []mdns.RR{record}, now.Add(-time.Minute), now.Add(time.Hour)))
	}
	if err := ValidateDenialProof("example.", "foo.example.", mdns.TypeA, mdns.RcodeNameError, proof, signatures, []*mdns.DNSKEY{key}, now); err != nil {
		t.Fatalf("valid NSEC NXDOMAIN proof error = %v", err)
	}
	if err := ValidateDenialProof("example.", "foo.example.", mdns.TypeA, mdns.RcodeNameError, proof[:1], signatures[:1], []*mdns.DNSKEY{key}, now); !errors.Is(err, ErrDNSSECDenial) {
		t.Fatalf("proof missing next-closer coverage error = %v, want invalid denial", err)
	}
}

func TestValidateNSEC3NODATAProofAndIterationBound(t *testing.T) {
	key, signer := dnssecValidationKey(t, "example.")
	hash := mdns.HashName("host.example.", mdns.SHA1, 0, "")
	proof := &mdns.NSEC3{
		Hdr:        mdns.RR_Header{Name: hash + ".example.", Rrtype: mdns.TypeNSEC3, Class: mdns.ClassINET, Ttl: 300},
		Hash:       mdns.SHA1,
		NextDomain: hash,
		TypeBitMap: []uint16{mdns.TypeA, mdns.TypeRRSIG, mdns.TypeNSEC3},
	}
	now := time.Now().UTC().Truncate(time.Second)
	signature := dnssecValidationSignature(t, signer, key, []mdns.RR{proof}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := ValidateDenialProof("example.", "host.example.", mdns.TypeAAAA, mdns.RcodeSuccess, []mdns.RR{proof}, []*mdns.RRSIG{signature}, []*mdns.DNSKEY{key}, now); err != nil {
		t.Fatalf("valid NSEC3 NODATA proof error = %v", err)
	}
	proof.Iterations = maxDNSSECNSEC3Iterations + 1
	proof.Hdr.Name = mdns.HashName("host.example.", mdns.SHA1, proof.Iterations, "") + ".example."
	signature = dnssecValidationSignature(t, signer, key, []mdns.RR{proof}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := ValidateDenialProof("example.", "host.example.", mdns.TypeAAAA, mdns.RcodeSuccess, []mdns.RR{proof}, []*mdns.RRSIG{signature}, []*mdns.DNSKEY{key}, now); !errors.Is(err, ErrDNSSECDenial) {
		t.Fatalf("over-limit NSEC3 proof error = %v, want invalid denial", err)
	}
}

func TestValidateNSEC3NameErrorProofAndOptOut(t *testing.T) {
	key, signer := dnssecValidationKey(t, "example.")
	closestHash := mdns.HashName("example.", mdns.SHA1, 0, "")
	proof := &mdns.NSEC3{
		Hdr:        mdns.RR_Header{Name: closestHash + ".example.", Rrtype: mdns.TypeNSEC3, Class: mdns.ClassINET, Ttl: 300},
		Hash:       mdns.SHA1,
		NextDomain: closestHash,
		TypeBitMap: []uint16{mdns.TypeNS, mdns.TypeSOA, mdns.TypeRRSIG, mdns.TypeNSEC3},
	}
	now := time.Now().UTC().Truncate(time.Second)
	signature := dnssecValidationSignature(t, signer, key, []mdns.RR{proof}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := ValidateDenialProof("example.", "missing.example.", mdns.TypeA, mdns.RcodeNameError, []mdns.RR{proof}, []*mdns.RRSIG{signature}, []*mdns.DNSKEY{key}, now); err != nil {
		t.Fatalf("valid NSEC3 NXDOMAIN proof error = %v", err)
	}
	proof.Flags = 1
	signature = dnssecValidationSignature(t, signer, key, []mdns.RR{proof}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := ValidateDenialProof("example.", "missing.example.", mdns.TypeA, mdns.RcodeNameError, []mdns.RR{proof}, []*mdns.RRSIG{signature}, []*mdns.DNSKEY{key}, now); !errors.Is(err, ErrDNSSECDenial) {
		t.Fatalf("opt-out NSEC3 NXDOMAIN proof error = %v, want invalid denial", err)
	}
}

func mustDNSSECProofRR(t *testing.T, text string) mdns.RR {
	t.Helper()
	record, err := mdns.NewRR(text)
	if err != nil {
		t.Fatalf("parse denial record: %v", err)
	}
	return record
}
