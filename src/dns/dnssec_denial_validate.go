package dns

import (
	"errors"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// ErrDNSSECDenial means the supplied authenticated denial does not prove the response.
var ErrDNSSECDenial = errors.New("dns: DNSSEC denial proof is invalid")

const maxDNSSECNSEC3Iterations = 150

// ValidateDenialProof authenticates the NSEC or NSEC3 proof for NODATA and
// NXDOMAIN responses before the caller accepts a negative answer.
func ValidateDenialProof(zoneName, queriedName string, qtype uint16, rcode int, proof []mdns.RR,
	signatures []*mdns.RRSIG, keys []*mdns.DNSKEY, now time.Time) error {
	zone := mdns.CanonicalName(zoneName)
	name := mdns.CanonicalName(queriedName)
	if zone == "" || name == "" || !mdns.IsSubDomain(zone, name) || len(proof) == 0 {
		return ErrDNSSECDenial
	}
	if proof[0] == nil || proof[0].Header() == nil {
		return ErrDNSSECDenial
	}
	proofType := proof[0].Header().Rrtype
	for _, record := range proof {
		if record == nil || record.Header() == nil || record.Header().Rrtype != proofType {
			return ErrDNSSECDenial
		}
	}
	if err := validateDenialRRsets(proof, signatures, keys, now); err != nil {
		return err
	}
	switch rcode {
	case mdns.RcodeSuccess:
		return validateNoData(zone, name, qtype, proof)
	case mdns.RcodeNameError:
		return validateNameError(zone, name, proof)
	default:
		return ErrDNSSECDenial
	}
}

type denialRRset struct {
	owner    string
	typeCode uint16
	records  []mdns.RR
}

func validateDenialRRsets(proof []mdns.RR, signatures []*mdns.RRSIG, keys []*mdns.DNSKEY, now time.Time) error {
	groups := make(map[string]denialRRset)
	for _, record := range proof {
		if record == nil || record.Header() == nil || record.Header().Class != mdns.ClassINET {
			return ErrDNSSECDenial
		}
		typeCode := record.Header().Rrtype
		if typeCode != mdns.TypeNSEC && typeCode != mdns.TypeNSEC3 {
			return ErrDNSSECDenial
		}
		owner := mdns.CanonicalName(record.Header().Name)
		key := owner + "|" + mdns.TypeToString[typeCode]
		group := groups[key]
		group.owner, group.typeCode = owner, typeCode
		group.records = append(group.records, record)
		groups[key] = group
	}
	for _, group := range groups {
		matching := make([]*mdns.RRSIG, 0, 1)
		for _, signature := range signatures {
			if signature != nil && signature.TypeCovered == group.typeCode &&
				strings.EqualFold(mdns.CanonicalName(signature.Hdr.Name), group.owner) {
				matching = append(matching, signature)
			}
		}
		if err := ValidateRRSet(group.records, matching, keys, now); err != nil {
			return err
		}
	}
	return nil
}

func validateNoData(zone, name string, qtype uint16, proof []mdns.RR) error {
	for _, record := range proof {
		switch nsec := record.(type) {
		case *mdns.NSEC:
			if !mdns.IsSubDomain(zone, mdns.CanonicalName(nsec.Hdr.Name)) ||
				!mdns.IsSubDomain(zone, mdns.CanonicalName(nsec.NextDomain)) ||
				!strings.EqualFold(mdns.CanonicalName(nsec.Hdr.Name), name) {
				continue
			}
			if bitmapHas(nsec.TypeBitMap, qtype) || bitmapHas(nsec.TypeBitMap, mdns.TypeCNAME) {
				return ErrDNSSECDenial
			}
			return nil
		case *mdns.NSEC3:
			if !validNSEC3ForZone(nsec, zone) || !nsec.Match(name) {
				continue
			}
			if bitmapHas(nsec.TypeBitMap, qtype) || bitmapHas(nsec.TypeBitMap, mdns.TypeCNAME) {
				return ErrDNSSECDenial
			}
			return nil
		}
	}
	return ErrDNSSECDenial
}

func validateNameError(zone, name string, proof []mdns.RR) error {
	if containsNSEC3(proof) {
		return validateNSEC3NameError(zone, name, proof)
	}
	return validateNSECNameError(zone, name, proof)
}

func validateNSECNameError(zone, name string, proof []mdns.RR) error {
	nsecs := make([]*mdns.NSEC, 0, len(proof))
	for _, record := range proof {
		nsec, ok := record.(*mdns.NSEC)
		if !ok || !mdns.IsSubDomain(zone, mdns.CanonicalName(nsec.Hdr.Name)) ||
			!mdns.IsSubDomain(zone, mdns.CanonicalName(nsec.NextDomain)) {
			return ErrDNSSECDenial
		}
		nsecs = append(nsecs, nsec)
	}
	closest := closestExistingName(zone, name, func(candidate string) bool {
		for _, nsec := range nsecs {
			if strings.EqualFold(mdns.CanonicalName(nsec.Hdr.Name), candidate) {
				return true
			}
		}
		return false
	})
	if closest == "" {
		return ErrDNSSECDenial
	}
	nextCloser := nextCloserName(name, closest)
	wildcard := "*." + closest
	if nextCloser == "" || !nsecCoversAny(nsecs, nextCloser) || !nsecCoversAny(nsecs, wildcard) {
		return ErrDNSSECDenial
	}
	return nil
}

func validateNSEC3NameError(zone, name string, proof []mdns.RR) error {
	nsecs := make([]*mdns.NSEC3, 0, len(proof))
	for _, record := range proof {
		nsec, ok := record.(*mdns.NSEC3)
		if !ok || !validNSEC3ForZone(nsec, zone) {
			return ErrDNSSECDenial
		}
		nsecs = append(nsecs, nsec)
	}
	if len(nsecs) == 0 {
		return ErrDNSSECDenial
	}
	parameter := nsecs[0]
	for _, nsec := range nsecs[1:] {
		if nsec.Hash != parameter.Hash || nsec.Iterations != parameter.Iterations || !strings.EqualFold(nsec.Salt, parameter.Salt) {
			return ErrDNSSECDenial
		}
	}
	closest := closestExistingName(zone, name, func(candidate string) bool {
		for _, nsec := range nsecs {
			if nsec.Match(candidate) {
				return true
			}
		}
		return false
	})
	if closest == "" {
		return ErrDNSSECDenial
	}
	nextCloser := nextCloserName(name, closest)
	wildcard := "*." + closest
	if nextCloser == "" || !nsec3CoversAny(nsecs, nextCloser) || !nsec3CoversAny(nsecs, wildcard) {
		return ErrDNSSECDenial
	}
	return nil
}

func validNSEC3ForZone(record *mdns.NSEC3, zone string) bool {
	if record == nil || record.Hash != mdns.SHA1 || record.Iterations > maxDNSSECNSEC3Iterations ||
		len(record.Salt)/2 > 32 || len(record.Salt)%2 != 0 {
		return false
	}
	owner := mdns.CanonicalName(record.Hdr.Name)
	return mdns.IsSubDomain(zone, owner) && owner != zone
}

func closestExistingName(zone, name string, exists func(string) bool) string {
	candidate := mdns.CanonicalName(name)
	for mdns.IsSubDomain(zone, candidate) {
		if exists(candidate) {
			return candidate
		}
		if candidate == zone {
			break
		}
		labels := mdns.SplitDomainName(candidate)
		if len(labels) == 0 {
			break
		}
		candidate = strings.Join(labels[1:], ".") + "."
	}
	return ""
}

func nextCloserName(name, closest string) string {
	nameLabels := mdns.SplitDomainName(mdns.CanonicalName(name))
	closestLabels := mdns.SplitDomainName(mdns.CanonicalName(closest))
	if len(nameLabels) <= len(closestLabels) || !mdns.IsSubDomain(closest, name) {
		return ""
	}
	return strings.Join(nameLabels[len(nameLabels)-len(closestLabels)-1:], ".") + "."
}

func nsecCoversAny(records []*mdns.NSEC, name string) bool {
	for _, record := range records {
		owner := mdns.CanonicalName(record.Hdr.Name)
		next := mdns.CanonicalName(record.NextDomain)
		name = mdns.CanonicalName(name)
		ownerToNext := dnssecCanonicalCompare(owner, next)
		ownerToName := dnssecCanonicalCompare(owner, name)
		nameToNext := dnssecCanonicalCompare(name, next)
		if ownerToNext < 0 && ownerToName < 0 && nameToNext < 0 ||
			ownerToNext >= 0 && (ownerToName < 0 || nameToNext < 0) {
			return true
		}
	}
	return false
}

func dnssecCanonicalCompare(left, right string) int {
	leftLabels := mdns.SplitDomainName(strings.ToLower(mdns.CanonicalName(left)))
	rightLabels := mdns.SplitDomainName(strings.ToLower(mdns.CanonicalName(right)))
	for i, j := len(leftLabels)-1, len(rightLabels)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if comparison := strings.Compare(leftLabels[i], rightLabels[j]); comparison != 0 {
			return comparison
		}
	}
	switch {
	case len(leftLabels) < len(rightLabels):
		return -1
	case len(leftLabels) > len(rightLabels):
		return 1
	default:
		return 0
	}
}

func nsec3CoversAny(records []*mdns.NSEC3, name string) bool {
	for _, record := range records {
		if record.Flags&1 == 0 && record.Cover(name) {
			return true
		}
	}
	return false
}

func containsNSEC3(records []mdns.RR) bool {
	for _, record := range records {
		if record != nil && record.Header().Rrtype == mdns.TypeNSEC3 {
			return true
		}
	}
	return false
}

func bitmapHas(bitmap []uint16, rrType uint16) bool {
	for _, candidate := range bitmap {
		if candidate == rrType {
			return true
		}
	}
	return false
}
