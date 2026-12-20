package dns

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

var (
	// ErrDNSSECBogus means the supplied DNSSEC chain did not authenticate.
	ErrDNSSECBogus = errors.New("dns: DNSSEC validation failed")
	// ErrDNSSECUnsupported means validation requires an algorithm not supported here.
	ErrDNSSECUnsupported = errors.New("dns: DNSSEC algorithm is unsupported")
)

const rootTrustAnchorTTL = 86400

// DefaultRootTrustAnchors returns IANA's currently published root DS anchors.
func DefaultRootTrustAnchors() []*mdns.DS {
	return []*mdns.DS{
		{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeDS, Class: mdns.ClassINET, Ttl: rootTrustAnchorTTL}, KeyTag: 20326, Algorithm: mdns.RSASHA256, DigestType: mdns.SHA256, Digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
		{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeDS, Class: mdns.ClassINET, Ttl: rootTrustAnchorTTL}, KeyTag: 38696, Algorithm: mdns.RSASHA256, DigestType: mdns.SHA256, Digest: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"},
	}
}

// DNSKEYMatchesDS verifies the key identity and supported digest of one DS.
func DNSKEYMatchesDS(key *mdns.DNSKEY, ds *mdns.DS) bool {
	if key == nil || ds == nil || key.Hdr.Rrtype != mdns.TypeDNSKEY || ds.Hdr.Rrtype != mdns.TypeDS ||
		key.Hdr.Class != ds.Hdr.Class || key.KeyTag() != ds.KeyTag || key.Algorithm != ds.Algorithm ||
		!strings.EqualFold(mdns.CanonicalName(key.Hdr.Name), mdns.CanonicalName(ds.Hdr.Name)) || !dnssecDigestAllowed(ds.DigestType) {
		return false
	}
	computed := key.ToDS(ds.DigestType)
	if computed == nil {
		return false
	}
	actualDigest, err := hex.DecodeString(ds.Digest)
	if err != nil {
		return false
	}
	computedDigest, err := hex.DecodeString(computed.Digest)
	return err == nil && len(actualDigest) == len(computedDigest) && subtle.ConstantTimeCompare(actualDigest, computedDigest) == 1
}

// ValidateRRSet verifies one RRset against its matching DNSKEY and RRSIG records.
func ValidateRRSet(rrset []mdns.RR, signatures []*mdns.RRSIG, keys []*mdns.DNSKEY, now time.Time) error {
	if !mdns.IsRRset(rrset) || now.IsZero() || len(signatures) == 0 || len(keys) == 0 {
		return ErrDNSSECBogus
	}
	header := rrset[0].Header()
	if header.Rrtype == mdns.TypeRRSIG || header.Rrtype == mdns.TypeOPT || header.Rrtype == mdns.TypeTSIG {
		return ErrDNSSECBogus
	}
	unsupported := false
	supported := false
	for _, signature := range signatures {
		if signature == nil || signature.Hdr.Rrtype != mdns.TypeRRSIG || signature.TypeCovered != header.Rrtype ||
			signature.Hdr.Class != header.Class || !strings.EqualFold(mdns.CanonicalName(signature.Hdr.Name), mdns.CanonicalName(header.Name)) {
			continue
		}
		if !dnssecAlgorithmAllowed(signature.Algorithm) {
			unsupported = true
			continue
		}
		supported = true
		if !signature.ValidityPeriod(now) {
			continue
		}
		for _, key := range keys {
			if key == nil || key.Protocol != 3 || key.Flags&mdns.ZONE == 0 || !dnssecAlgorithmAllowed(key.Algorithm) ||
				key.Algorithm != signature.Algorithm || key.KeyTag() != signature.KeyTag ||
				!strings.EqualFold(mdns.CanonicalName(key.Hdr.Name), mdns.CanonicalName(signature.SignerName)) {
				continue
			}
			if err := signature.Verify(key, rrset); err == nil {
				return nil
			}
		}
	}
	if !supported && unsupported {
		return ErrDNSSECUnsupported
	}
	return ErrDNSSECBogus
}

// ValidateDelegation authenticates a child's DS and DNSKEY RRsets using the
// already trusted parent keys and returns the child's DNSKEY set on success.
func ValidateDelegation(childName string, dsRecords []*mdns.DS, dsSignatures []*mdns.RRSIG, parentKeys []*mdns.DNSKEY,
	childKeys []*mdns.DNSKEY, childSignatures []*mdns.RRSIG, now time.Time) ([]*mdns.DNSKEY, error) {
	canonicalChild := mdns.CanonicalName(childName)
	if canonicalChild == "" || len(dsRecords) == 0 || len(childKeys) == 0 {
		return nil, ErrDNSSECBogus
	}
	dsRRset := make([]mdns.RR, 0, len(dsRecords))
	for _, ds := range dsRecords {
		if ds == nil || ds.Hdr.Rrtype != mdns.TypeDS || ds.Hdr.Class != mdns.ClassINET ||
			!strings.EqualFold(mdns.CanonicalName(ds.Hdr.Name), canonicalChild) || !dnssecDigestAllowed(ds.DigestType) {
			return nil, ErrDNSSECBogus
		}
		dsRRset = append(dsRRset, ds)
	}
	if err := ValidateRRSet(dsRRset, dsSignatures, parentKeys, now); err != nil {
		return nil, fmt.Errorf("%w: child DS RRset", err)
	}
	trustedChildKeys := make([]*mdns.DNSKEY, 0, len(childKeys))
	childRRset := make([]mdns.RR, 0, len(childKeys))
	for _, key := range childKeys {
		if key == nil || key.Hdr.Rrtype != mdns.TypeDNSKEY || key.Hdr.Class != mdns.ClassINET || key.Protocol != 3 ||
			key.Flags&mdns.ZONE == 0 || !strings.EqualFold(mdns.CanonicalName(key.Hdr.Name), canonicalChild) {
			return nil, ErrDNSSECBogus
		}
		childRRset = append(childRRset, key)
		for _, ds := range dsRecords {
			if DNSKEYMatchesDS(key, ds) {
				trustedChildKeys = append(trustedChildKeys, key)
				break
			}
		}
	}
	if len(trustedChildKeys) == 0 {
		return nil, ErrDNSSECBogus
	}
	if err := ValidateRRSet(childRRset, childSignatures, trustedChildKeys, now); err != nil {
		return nil, fmt.Errorf("%w: child DNSKEY RRset", err)
	}
	return append([]*mdns.DNSKEY(nil), childKeys...), nil
}

// DNSSECDelegationProof carries the authenticated parent DS and child DNSKEY
// RRsets for one secure delegation in a root-to-leaf validation chain.
type DNSSECDelegationProof struct {
	Name               string
	DS                 []*mdns.DS
	DSSignatures       []*mdns.RRSIG
	DSDenial           []mdns.RR
	DSDenialSignatures []*mdns.RRSIG
	DSRcode            int
	DNSKEYs            []*mdns.DNSKEY
	DNSKEYSignatures   []*mdns.RRSIG
}

// ValidateSecureDNSKEYChain authenticates the root and each child keyset in
// order, returning only keys reachable through a fully secure DS chain.
func ValidateSecureDNSKEYChain(rootKeys []*mdns.DNSKEY, rootSignatures []*mdns.RRSIG,
	delegations []DNSSECDelegationProof, now time.Time) (map[string][]*mdns.DNSKEY, error) {
	trusted, secure, err := ValidateDNSSECKeyChain(rootKeys, rootSignatures, delegations, now)
	if err != nil {
		return nil, err
	}
	if !secure {
		return nil, ErrDNSSECBogus
	}
	return trusted, nil
}

func validateSecureDNSKEYChainWithAnchors(rootKeys []*mdns.DNSKEY, rootSignatures []*mdns.RRSIG,
	delegations []DNSSECDelegationProof, anchors []*mdns.DS, now time.Time) (map[string][]*mdns.DNSKEY, error) {
	trusted, secure, err := validateDNSSECKeyChainWithAnchors(rootKeys, rootSignatures, delegations, anchors, now)
	if err != nil {
		return nil, err
	}
	if !secure {
		return nil, ErrDNSSECBogus
	}
	return trusted, nil
}

// ValidateDNSSECKeyChain authenticates the root and every secure delegation.
// An authenticated denial of DS marks the remaining path insecure without
// treating ordinary unsigned DNS data as a DNSSEC failure.
func ValidateDNSSECKeyChain(rootKeys []*mdns.DNSKEY, rootSignatures []*mdns.RRSIG,
	delegations []DNSSECDelegationProof, now time.Time) (map[string][]*mdns.DNSKEY, bool, error) {
	return validateDNSSECKeyChainWithAnchors(rootKeys, rootSignatures, delegations, DefaultRootTrustAnchors(), now)
}

func validateDNSSECKeyChainWithAnchors(rootKeys []*mdns.DNSKEY, rootSignatures []*mdns.RRSIG,
	delegations []DNSSECDelegationProof, anchors []*mdns.DS, now time.Time) (map[string][]*mdns.DNSKEY, bool, error) {
	if err := validateRootDNSKEYSetWithAnchors(rootKeys, rootSignatures, anchors, now); err != nil {
		return nil, false, err
	}
	trusted := map[string][]*mdns.DNSKEY{".": append([]*mdns.DNSKEY(nil), rootKeys...)}
	parentName := "."
	parentKeys := trusted[parentName]
	secure := true
	for _, delegation := range delegations {
		childName := mdns.CanonicalName(delegation.Name)
		if childName == "" || childName == parentName || !mdns.IsSubDomain(parentName, childName) {
			return nil, false, ErrDNSSECBogus
		}
		if !secure {
			parentName = childName
			continue
		}
		if len(delegation.DS) == 0 {
			if err := ValidateDenialProof(parentName, childName, mdns.TypeDS, delegation.DSRcode,
				delegation.DSDenial, delegation.DSDenialSignatures, parentKeys, now); err != nil {
				return nil, false, fmt.Errorf("%w: child DS absence for %s", err, childName)
			}
			secure = false
			parentName = childName
			parentKeys = nil
			continue
		}
		childKeys, err := ValidateDelegation(childName, delegation.DS, delegation.DSSignatures,
			parentKeys, delegation.DNSKEYs, delegation.DNSKEYSignatures, now)
		if err != nil {
			return nil, false, fmt.Errorf("%w: delegation %s", err, childName)
		}
		trusted[childName] = childKeys
		parentName, parentKeys = childName, childKeys
	}
	return trusted, secure, nil
}

// ValidateSecureDNSResponse verifies every answer RRset and any NSEC/NSEC3
// denial proof against DNSKEYs returned by ValidateSecureDNSKEYChain.
func ValidateSecureDNSResponse(question mdns.Question, response *mdns.Msg,
	trustedKeys map[string][]*mdns.DNSKEY, now time.Time) error {
	if response == nil || response.Truncated || len(response.Question) != 1 ||
		!strings.EqualFold(mdns.CanonicalName(response.Question[0].Name), mdns.CanonicalName(question.Name)) ||
		response.Question[0].Qtype != question.Qtype || response.Question[0].Qclass != question.Qclass ||
		(response.Rcode != mdns.RcodeSuccess && response.Rcode != mdns.RcodeNameError) ||
		question.Qclass != mdns.ClassINET || question.Qtype == 0 {
		return ErrDNSSECBogus
	}
	if response.Rcode == mdns.RcodeSuccess && len(response.Answer) > 0 &&
		!recursivePositiveAnswerMatches(question, response) {
		return ErrDNSSECBogus
	}
	answerRRsets := response.Answer
	if synthetic, ok := unsignedDNAMEAnswer(question.Name, response.Answer); ok {
		answerRRsets = make([]mdns.RR, 0, len(response.Answer))
		for _, record := range response.Answer {
			cname, isCNAME := record.(*mdns.CNAME)
			if isCNAME && strings.EqualFold(mdns.CanonicalName(cname.Hdr.Name),
				mdns.CanonicalName(synthetic.Hdr.Name)) &&
				strings.EqualFold(mdns.CanonicalName(cname.Target), mdns.CanonicalName(synthetic.Target)) {
				continue
			}
			answerRRsets = append(answerRRsets, record)
		}
	}
	if err := validateResponseRRsets(answerRRsets, response.Answer, trustedKeys, now); err != nil {
		return err
	}
	negative := response.Rcode == mdns.RcodeNameError || len(response.Answer) == 0
	if !negative {
		return nil
	}
	var soa *mdns.SOA
	proof := make([]mdns.RR, 0)
	signatures := make([]*mdns.RRSIG, 0)
	for _, record := range response.Ns {
		switch value := record.(type) {
		case *mdns.SOA:
			soa = value
		case *mdns.NSEC, *mdns.NSEC3:
			proof = append(proof, record)
		case *mdns.RRSIG:
			signatures = append(signatures, value)
		}
	}
	if soa == nil || len(proof) == 0 {
		return ErrDNSSECBogus
	}
	if err := validateResponseRRsets([]mdns.RR{soa}, response.Ns, trustedKeys, now); err != nil {
		return err
	}
	zone := mdns.CanonicalName(soa.Hdr.Name)
	keys := trustedKeys[zone]
	if len(keys) == 0 {
		return ErrDNSSECBogus
	}
	return ValidateDenialProof(zone, question.Name, question.Qtype, response.Rcode, proof, signatures, keys, now)
}

func unsignedDNAMEAnswer(questionName string, answers []mdns.RR) (*mdns.CNAME, bool) {
	_, synthetic, found := recursiveDNAMEAlias(questionName, answers)
	if !found {
		return nil, false
	}
	return synthetic.(*mdns.CNAME), true
}

func validateResponseRRsets(records, signatureRecords []mdns.RR, trustedKeys map[string][]*mdns.DNSKEY, now time.Time) error {
	groups := make(map[string][]mdns.RR)
	owners := make(map[string]string)
	types := make(map[string]uint16)
	for _, record := range records {
		if record == nil || record.Header() == nil {
			return ErrDNSSECBogus
		}
		header := record.Header()
		if header.Rrtype == mdns.TypeRRSIG || header.Rrtype == mdns.TypeOPT || header.Rrtype == mdns.TypeTSIG {
			continue
		}
		owner := mdns.CanonicalName(header.Name)
		key := owner + "|" + strconv.Itoa(int(header.Rrtype)) + "|" + strconv.Itoa(int(header.Class))
		groups[key] = append(groups[key], record)
		owners[key], types[key] = owner, header.Rrtype
	}
	if len(groups) == 0 && len(records) > 0 {
		return ErrDNSSECUnsupported
	}
	for key, rrset := range groups {
		candidateKeys := make([]*mdns.DNSKEY, 0)
		for zone, keys := range trustedKeys {
			canonicalZone := mdns.CanonicalName(zone)
			if mdns.IsSubDomain(canonicalZone, owners[key]) {
				candidateKeys = append(candidateKeys, keys...)
			}
		}
		matchingSignatures := make([]*mdns.RRSIG, 0)
		for _, record := range signatureRecords {
			signature, ok := record.(*mdns.RRSIG)
			if ok && signature.TypeCovered == types[key] &&
				strings.EqualFold(mdns.CanonicalName(signature.Hdr.Name), owners[key]) {
				matchingSignatures = append(matchingSignatures, signature)
			}
		}
		if err := ValidateRRSet(rrset, matchingSignatures, candidateKeys, now); err != nil {
			return err
		}
	}
	return nil
}

// ValidateRootDNSKEYSet authenticates the root DNSKEY RRset against IANA's anchors.
func ValidateRootDNSKEYSet(keys []*mdns.DNSKEY, signatures []*mdns.RRSIG, now time.Time) error {
	return validateRootDNSKEYSetWithAnchors(keys, signatures, DefaultRootTrustAnchors(), now)
}

func validateRootDNSKEYSetWithAnchors(keys []*mdns.DNSKEY, signatures []*mdns.RRSIG, anchors []*mdns.DS, now time.Time) error {
	trusted := make([]*mdns.DNSKEY, 0, len(keys))
	for _, key := range keys {
		if key == nil || !strings.EqualFold(mdns.CanonicalName(key.Hdr.Name), ".") || key.Hdr.Class != mdns.ClassINET ||
			key.Hdr.Rrtype != mdns.TypeDNSKEY || key.Protocol != 3 || key.Flags&mdns.ZONE == 0 {
			return ErrDNSSECBogus
		}
		for _, anchor := range anchors {
			if DNSKEYMatchesDS(key, anchor) {
				trusted = append(trusted, key)
				break
			}
		}
	}
	if len(trusted) == 0 {
		return ErrDNSSECBogus
	}
	return ValidateRRSet(dnskeyRRset(keys), signatures, trusted, now)
}

func dnskeyRRset(keys []*mdns.DNSKEY) []mdns.RR {
	records := make([]mdns.RR, 0, len(keys))
	for _, key := range keys {
		if key != nil {
			records = append(records, key)
		}
	}
	return records
}

func dnssecAlgorithmAllowed(algorithm uint8) bool {
	switch algorithm {
	case mdns.RSASHA1, mdns.RSASHA1NSEC3SHA1, mdns.RSASHA256, mdns.RSASHA512,
		mdns.ECDSAP256SHA256, mdns.ECDSAP384SHA384, mdns.ED25519, mdns.ED448:
		return true
	default:
		return false
	}
}

func dnssecDigestAllowed(digest uint8) bool {
	return digest == mdns.SHA1 || digest == mdns.SHA256 || digest == mdns.SHA384
}
