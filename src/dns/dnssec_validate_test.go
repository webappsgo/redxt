package dns

import (
	"crypto"
	"errors"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestDefaultRootTrustAnchorsMatchIANAKeys(t *testing.T) {
	tests := []struct {
		key string
	}{
		{key: ". 86400 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU="},
		{key: ". 86400 IN DNSKEY 257 3 8 AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc="},
	}
	anchors := DefaultRootTrustAnchors()
	if len(anchors) != len(tests) {
		t.Fatalf("root trust anchor count = %d, want %d", len(anchors), len(tests))
	}
	for i, test := range tests {
		rr, err := mdns.NewRR(test.key)
		if err != nil {
			t.Fatalf("parse IANA root DNSKEY %d: %v", i, err)
		}
		key := rr.(*mdns.DNSKEY)
		if !DNSKEYMatchesDS(key, anchors[i]) {
			t.Errorf("IANA root key %d does not match its DS anchor", i)
		}
	}
}

func TestValidateRRSetChecksSignatureAndValidity(t *testing.T) {
	key, signer := dnssecValidationKey(t, "example.")
	record, err := mdns.NewRR("www.example. 300 IN A 192.0.2.8")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	signature := dnssecValidationSignature(t, signer, key, []mdns.RR{record}, now.Add(-time.Minute), now.Add(time.Hour))
	if err := ValidateRRSet([]mdns.RR{record}, []*mdns.RRSIG{signature}, []*mdns.DNSKEY{key}, now); err != nil {
		t.Fatalf("ValidateRRSet() error = %v", err)
	}

	tampered := mdns.Copy(record)
	tampered.(*mdns.A).A[3] = 9
	if err := ValidateRRSet([]mdns.RR{tampered}, []*mdns.RRSIG{signature}, []*mdns.DNSKEY{key}, now); !errors.Is(err, ErrDNSSECBogus) {
		t.Fatalf("tampered RRset error = %v, want DNSSEC bogus", err)
	}
	if err := ValidateRRSet([]mdns.RR{record}, []*mdns.RRSIG{signature}, []*mdns.DNSKEY{key}, now.Add(2*time.Hour)); !errors.Is(err, ErrDNSSECBogus) {
		t.Fatalf("expired signature error = %v, want DNSSEC bogus", err)
	}
	if err := ValidateRRSet([]mdns.RR{record}, nil, []*mdns.DNSKEY{key}, now); !errors.Is(err, ErrDNSSECBogus) {
		t.Fatalf("unsigned RRset error = %v, want DNSSEC bogus", err)
	}
	unsupported := mdns.Copy(signature).(*mdns.RRSIG)
	unsupported.Algorithm = 250
	if err := ValidateRRSet([]mdns.RR{record}, []*mdns.RRSIG{unsupported}, []*mdns.DNSKEY{key}, now); !errors.Is(err, ErrDNSSECUnsupported) {
		t.Fatalf("unsupported signature algorithm error = %v, want unsupported", err)
	}
}

func TestDNSKEYMatchesDSRequiresExactOwnerAlgorithmAndDigest(t *testing.T) {
	key, _ := dnssecValidationKey(t, "child.example.")
	ds := key.ToDS(mdns.SHA256)
	if !DNSKEYMatchesDS(key, ds) {
		t.Fatal("DNSKEYMatchesDS() rejected the matching DS")
	}
	wrongOwner := mdns.Copy(ds).(*mdns.DS)
	wrongOwner.Hdr.Name = "other.example."
	wrongDigest := mdns.Copy(ds).(*mdns.DS)
	wrongDigest.Digest = strings.Repeat("0", len(ds.Digest))
	wrongAlgorithm := mdns.Copy(ds).(*mdns.DS)
	wrongAlgorithm.Algorithm++
	wrongDigestType := mdns.Copy(ds).(*mdns.DS)
	wrongDigestType.DigestType = 3
	for name, candidate := range map[string]*mdns.DS{
		"owner": wrongOwner, "digest": wrongDigest, "algorithm": wrongAlgorithm, "digest type": wrongDigestType,
	} {
		t.Run(name, func(t *testing.T) {
			if DNSKEYMatchesDS(key, candidate) {
				t.Fatalf("DNSKEYMatchesDS() accepted the wrong %s", name)
			}
		})
	}
}

func TestValidateDelegationAuthenticatesParentDSAndChildDNSKEY(t *testing.T) {
	parent, parentSigner := dnssecValidationKey(t, "example.")
	child, childSigner := dnssecValidationKey(t, "child.example.")
	now := time.Now().UTC().Truncate(time.Second)
	ds := child.ToDS(mdns.SHA256)
	dsSignature := dnssecValidationSignature(t, parentSigner, parent, []mdns.RR{ds}, now.Add(-time.Minute), now.Add(time.Hour))
	childSignature := dnssecValidationSignature(t, childSigner, child, []mdns.RR{child}, now.Add(-time.Minute), now.Add(time.Hour))
	keys, err := ValidateDelegation("CHILD.example.", []*mdns.DS{ds}, []*mdns.RRSIG{dsSignature}, []*mdns.DNSKEY{parent}, []*mdns.DNSKEY{child}, []*mdns.RRSIG{childSignature}, now)
	if err != nil || len(keys) != 1 || keys[0].KeyTag() != child.KeyTag() {
		t.Fatalf("ValidateDelegation() = (%v, %v), want the trusted child key", keys, err)
	}

	wrongParent, _ := dnssecValidationKey(t, "example.")
	if _, err := ValidateDelegation("child.example.", []*mdns.DS{ds}, []*mdns.RRSIG{dsSignature}, []*mdns.DNSKEY{wrongParent}, []*mdns.DNSKEY{child}, []*mdns.RRSIG{childSignature}, now); !errors.Is(err, ErrDNSSECBogus) {
		t.Fatalf("wrong parent key error = %v, want DNSSEC bogus", err)
	}
}

func TestValidateSecureDNSKEYChainAuthenticatesOrderedParentToLeafKeys(t *testing.T) {
	root, rootSigner := dnssecValidationKey(t, ".")
	com, comSigner := dnssecValidationKey(t, "com.")
	example, exampleSigner := dnssecValidationKey(t, "example.com.")
	now := time.Now().UTC().Truncate(time.Second)
	rootSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{root}, now.Add(-time.Minute), now.Add(time.Hour))
	comDS := com.ToDS(mdns.SHA256)
	comDSSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{comDS}, now.Add(-time.Minute), now.Add(time.Hour))
	comSignature := dnssecValidationSignature(t, comSigner, com, []mdns.RR{com}, now.Add(-time.Minute), now.Add(time.Hour))
	exampleDS := example.ToDS(mdns.SHA256)
	exampleDSSignature := dnssecValidationSignature(t, comSigner, com, []mdns.RR{exampleDS}, now.Add(-time.Minute), now.Add(time.Hour))
	exampleSignature := dnssecValidationSignature(t, exampleSigner, example, []mdns.RR{example}, now.Add(-time.Minute), now.Add(time.Hour))
	rootAnchor := root.ToDS(mdns.SHA256)
	proofs := []DNSSECDelegationProof{
		{Name: "com.", DS: []*mdns.DS{comDS}, DSSignatures: []*mdns.RRSIG{comDSSignature}, DNSKEYs: []*mdns.DNSKEY{com}, DNSKEYSignatures: []*mdns.RRSIG{comSignature}},
		{Name: "example.com.", DS: []*mdns.DS{exampleDS}, DSSignatures: []*mdns.RRSIG{exampleDSSignature}, DNSKEYs: []*mdns.DNSKEY{example}, DNSKEYSignatures: []*mdns.RRSIG{exampleSignature}},
	}

	trusted, err := validateSecureDNSKEYChainWithAnchors([]*mdns.DNSKEY{root}, []*mdns.RRSIG{rootSignature}, proofs, []*mdns.DS{rootAnchor}, now)
	if err != nil {
		t.Fatalf("validateSecureDNSKEYChainWithAnchors() error = %v", err)
	}
	if len(trusted) != 3 || trusted["example.com."][0].KeyTag() != example.KeyTag() {
		t.Fatalf("trusted chain = %v", trusted)
	}

	for name, broken := range map[string][]DNSSECDelegationProof{
		"reversed":       {proofs[1], proofs[0]},
		"skipped parent": {proofs[1]},
		"tampered parent DS": func() []DNSSECDelegationProof {
			wrongDS := mdns.Copy(comDS).(*mdns.DS)
			wrongDS.Digest = strings.Repeat("0", len(wrongDS.Digest))
			wrongProof := proofs[0]
			wrongProof.DS = []*mdns.DS{wrongDS}
			return []DNSSECDelegationProof{wrongProof, proofs[1]}
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := validateSecureDNSKEYChainWithAnchors([]*mdns.DNSKEY{root}, []*mdns.RRSIG{rootSignature}, broken, []*mdns.DS{rootAnchor}, now); !errors.Is(err, ErrDNSSECBogus) {
				t.Fatalf("invalid chain error = %v, want DNSSEC bogus", err)
			}
		})
	}
}

func TestValidateDNSSECKeyChainRecognizesAuthenticatedInsecureDelegation(t *testing.T) {
	root, rootSigner := dnssecValidationKey(t, ".")
	now := time.Now().UTC().Truncate(time.Second)
	rootSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{root}, now.Add(-time.Minute), now.Add(time.Hour))
	rootAnchor := root.ToDS(mdns.SHA256)
	nsec := mustDNSSECProofRR(t, "com. 300 IN NSEC coo. NS RRSIG NSEC")
	nsecSignature := dnssecValidationSignature(t, rootSigner, root, []mdns.RR{nsec}, now.Add(-time.Minute), now.Add(time.Hour))
	proof := DNSSECDelegationProof{
		Name: "com.", DSRcode: mdns.RcodeSuccess, DSDenial: []mdns.RR{nsec}, DSDenialSignatures: []*mdns.RRSIG{nsecSignature},
	}
	trusted, secure, err := validateDNSSECKeyChainWithAnchors([]*mdns.DNSKEY{root}, []*mdns.RRSIG{rootSignature},
		[]DNSSECDelegationProof{proof}, []*mdns.DS{rootAnchor}, now)
	if err != nil || secure || len(trusted) != 1 {
		t.Fatalf("authenticated insecure delegation = (%v, %t, %v), want root-only insecure chain", trusted, secure, err)
	}
	invalid := mdns.Copy(nsec).(*mdns.NSEC)
	invalid.TypeBitMap = append(invalid.TypeBitMap, mdns.TypeDS)
	proof.DSDenial = []mdns.RR{invalid}
	proof.DSDenialSignatures = []*mdns.RRSIG{dnssecValidationSignature(t, rootSigner, root, []mdns.RR{invalid}, now.Add(-time.Minute), now.Add(time.Hour))}
	if _, _, err := validateDNSSECKeyChainWithAnchors([]*mdns.DNSKEY{root}, []*mdns.RRSIG{rootSignature},
		[]DNSSECDelegationProof{proof}, []*mdns.DS{rootAnchor}, now); !errors.Is(err, ErrDNSSECDenial) {
		t.Fatalf("DS-present denial error = %v, want invalid denial", err)
	}
}

func TestValidateSecureDNSResponseAuthenticatesAnswerRRsets(t *testing.T) {
	key, signer := dnssecValidationKey(t, "example.")
	now := time.Now().UTC().Truncate(time.Second)
	answer, err := mdns.NewRR("www.example. 300 IN A 192.0.2.20")
	if err != nil {
		t.Fatal(err)
	}
	signature := dnssecValidationSignature(t, signer, key, []mdns.RR{answer}, now.Add(-time.Minute), now.Add(time.Hour))
	response := new(mdns.Msg)
	response.Answer = []mdns.RR{answer, signature}
	question := mdns.Question{Name: "www.example.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET}
	response.Question = []mdns.Question{question}
	keys := map[string][]*mdns.DNSKEY{"example.": {key}}
	if err := ValidateSecureDNSResponse(question, response, keys, now); err != nil {
		t.Fatalf("valid signed response error = %v", err)
	}
	unrelated, err := mdns.NewRR("other.example. 300 IN A 192.0.2.21")
	if err != nil {
		t.Fatal(err)
	}
	unrelatedSignature := dnssecValidationSignature(t, signer, key, []mdns.RR{unrelated},
		now.Add(-time.Minute), now.Add(time.Hour))
	response.Answer = []mdns.RR{unrelated, unrelatedSignature}
	if err := ValidateSecureDNSResponse(question, response, keys, now); !errors.Is(err, ErrDNSSECBogus) {
		t.Fatalf("unrelated signed answer error = %v, want DNSSEC bogus", err)
	}
	response.Answer = []mdns.RR{answer, signature}
	response.Answer[0] = mdns.Copy(answer)
	response.Answer[0].(*mdns.A).A[3] = 21
	if err := ValidateSecureDNSResponse(question, response, keys, now); !errors.Is(err, ErrDNSSECBogus) {
		t.Fatalf("tampered answer error = %v, want DNSSEC bogus", err)
	}
}

func TestValidateSecureDNSResponseAllowsUnsignedDNAMEGeneratedCNAME(t *testing.T) {
	key, signer := dnssecValidationKey(t, "example.")
	now := time.Now().UTC().Truncate(time.Second)
	dname, err := mdns.NewRR("sub.example. 300 IN DNAME target.example.net.")
	if err != nil {
		t.Fatal(err)
	}
	signature := dnssecValidationSignature(t, signer, key, []mdns.RR{dname}, now.Add(-time.Minute), now.Add(time.Hour))
	synthetic := &mdns.CNAME{Hdr: mdns.RR_Header{Name: "host.sub.example.", Rrtype: mdns.TypeCNAME,
		Class: mdns.ClassINET, Ttl: 300}, Target: "host.target.example.net."}
	response := new(mdns.Msg)
	question := mdns.Question{Name: "host.sub.example.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET}
	response.Question = []mdns.Question{question}
	response.Answer = []mdns.RR{dname, synthetic, signature}
	if err := ValidateSecureDNSResponse(question, response, map[string][]*mdns.DNSKEY{"example.": {key}}, now); err != nil {
		t.Fatalf("valid DNAME response with synthesized CNAME error = %v", err)
	}
}

func TestValidateSecureDNSResponseAuthenticatesNegativeProofAndSOA(t *testing.T) {
	key, signer := dnssecValidationKey(t, "example.")
	now := time.Now().UTC().Truncate(time.Second)
	soa := mustDNSSECProofRR(t, "example. 300 IN SOA ns.example. hostmaster.example. 1 3600 600 604800 60")
	nsec := mustDNSSECProofRR(t, "host.example. 300 IN NSEC next.example. A RRSIG NSEC")
	soaSignature := dnssecValidationSignature(t, signer, key, []mdns.RR{soa}, now.Add(-time.Minute), now.Add(time.Hour))
	nsecSignature := dnssecValidationSignature(t, signer, key, []mdns.RR{nsec}, now.Add(-time.Minute), now.Add(time.Hour))
	question := mdns.Question{Name: "host.example.", Qtype: mdns.TypeAAAA, Qclass: mdns.ClassINET}
	response := new(mdns.Msg)
	response.Question = []mdns.Question{question}
	response.Ns = []mdns.RR{soa, soaSignature, nsec, nsecSignature}
	trusted := map[string][]*mdns.DNSKEY{"example.": {key}}
	if err := ValidateSecureDNSResponse(question, response, trusted, now); err != nil {
		t.Fatalf("valid NODATA response error = %v", err)
	}
	response.Rcode = mdns.RcodeNameError
	if err := ValidateSecureDNSResponse(question, response, trusted, now); !errors.Is(err, ErrDNSSECDenial) {
		t.Fatalf("invalid NXDOMAIN proof error = %v, want invalid denial", err)
	}
}

func dnssecValidationKey(t *testing.T, name string) (*mdns.DNSKEY, crypto.Signer) {
	t.Helper()
	key := &mdns.DNSKEY{Hdr: mdns.RR_Header{Name: name, Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET, Ttl: 3600}, Flags: mdns.ZONE | mdns.SEP, Protocol: 3, Algorithm: mdns.ECDSAP256SHA256}
	private, err := key.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	signer, ok := private.(crypto.Signer)
	if !ok {
		t.Fatalf("generated signer type = %T, want crypto.Signer", private)
	}
	return key, signer
}

func dnssecValidationSignature(t *testing.T, signer crypto.Signer, key *mdns.DNSKEY, rrset []mdns.RR, inception, expiration time.Time) *mdns.RRSIG {
	t.Helper()
	first := rrset[0].Header()
	signature := &mdns.RRSIG{Hdr: mdns.RR_Header{Name: first.Name, Rrtype: mdns.TypeRRSIG, Class: first.Class, Ttl: first.Ttl}, TypeCovered: first.Rrtype, Algorithm: key.Algorithm, Labels: uint8(mdns.CountLabel(first.Name)), OrigTtl: first.Ttl, Expiration: uint32(expiration.Unix()), Inception: uint32(inception.Unix()), KeyTag: key.KeyTag(), SignerName: key.Hdr.Name}
	if err := signature.Sign(signer, rrset); err != nil {
		t.Fatalf("sign RRset: %v", err)
	}
	return signature
}
