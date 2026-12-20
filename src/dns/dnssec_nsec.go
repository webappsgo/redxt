package dns

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	mdns "github.com/miekg/dns"
)

func nsecChain(records []storedRR, zone Zone) ([]*mdns.NSEC, map[string][]uint16, error) {
	zoneName, err := canonicalName(zone.Name)
	if err != nil {
		return nil, nil, err
	}
	typesByName := map[string]map[uint16]struct{}{zoneName: {
		mdns.TypeSOA: {}, mdns.TypeDNSKEY: {}, mdns.TypeCDS: {}, mdns.TypeCDNSKEY: {}, mdns.TypeRRSIG: {},
	}}
	for _, record := range records {
		if record.rr == nil || !mdns.IsSubDomain(zoneName, record.name) {
			continue
		}
		rrType := record.rr.Header().Rrtype
		if rrType == mdns.TypeRRSIG || rrType == mdns.TypeNSEC || rrType == mdns.TypeNSEC3 || rrType == mdns.TypeNSEC3PARAM || rrType == mdns.TypeDNSKEY {
			continue
		}
		for name := record.name; name != "" && mdns.IsSubDomain(zoneName, name); name = parentName(name) {
			if typesByName[name] == nil {
				typesByName[name] = map[uint16]struct{}{mdns.TypeRRSIG: {}}
			}
			if name == record.name {
				typesByName[name][mdns.TypeRRSIG] = struct{}{}
				typesByName[name][rrType] = struct{}{}
			}
			if name == zoneName {
				break
			}
		}
	}

	owners := make([]string, 0, len(typesByName))
	for name := range typesByName {
		owners = append(owners, name)
	}
	sort.Slice(owners, func(i, j int) bool { return canonicalNameLess(owners[i], owners[j]) })
	chain := make([]*mdns.NSEC, 0, len(owners))
	for index, owner := range owners {
		bitmap := make([]uint16, 0, len(typesByName[owner])+1)
		for rrType := range typesByName[owner] {
			bitmap = append(bitmap, rrType)
		}
		bitmap = append(bitmap, mdns.TypeNSEC)
		sort.Slice(bitmap, func(i, j int) bool { return bitmap[i] < bitmap[j] })
		chain = append(chain, &mdns.NSEC{
			Hdr:        mdns.RR_Header{Name: owner, Rrtype: mdns.TypeNSEC, Class: mdns.ClassINET, Ttl: zone.DefaultTTL},
			NextDomain: owners[(index+1)%len(owners)],
			TypeBitMap: bitmap,
		})
	}
	typeBitmaps := make(map[string][]uint16, len(typesByName))
	for name, types := range typesByName {
		for rrType := range types {
			typeBitmaps[name] = append(typeBitmaps[name], rrType)
		}
		typeBitmaps[name] = append(typeBitmaps[name], mdns.TypeNSEC)
		sort.Slice(typeBitmaps[name], func(i, j int) bool { return typeBitmaps[name][i] < typeBitmaps[name][j] })
	}
	return chain, typeBitmaps, nil
}

func nsecDenialProofs(records []storedRR, zone Zone, qname string, qtype uint16, rcode int) ([]*mdns.NSEC, error) {
	chain, typeBitmaps, err := nsecChain(records, zone)
	if err != nil {
		return nil, err
	}
	zoneName, err := canonicalName(zone.Name)
	if err != nil {
		return nil, err
	}
	proofs := make([]*mdns.NSEC, 0, 3)
	seen := make(map[string]struct{}, 3)
	appendExact := func(name string) error {
		for _, rr := range chain {
			if strings.EqualFold(rr.Hdr.Name, name) {
				if _, duplicate := seen[rr.Hdr.Name]; !duplicate {
					seen[rr.Hdr.Name] = struct{}{}
					proofs = append(proofs, rr)
				}
				return nil
			}
		}
		return fmt.Errorf("dns: exact NSEC proof missing for %q", name)
	}
	appendCover := func(name string) error {
		for _, rr := range chain {
			if !strings.EqualFold(rr.Hdr.Name, name) && nsecCovers(rr.Hdr.Name, rr.NextDomain, name) {
				if _, duplicate := seen[rr.Hdr.Name]; !duplicate {
					seen[rr.Hdr.Name] = struct{}{}
					proofs = append(proofs, rr)
				}
				return nil
			}
		}
		return fmt.Errorf("dns: covering NSEC proof missing for %q", name)
	}
	bitmapDenies := func(name string) bool {
		for _, rrType := range typeBitmaps[name] {
			if rrType == qtype || (rrType == mdns.TypeCNAME && qtype != mdns.TypeCNAME) {
				return false
			}
		}
		return true
	}

	if rcode == mdns.RcodeNameError {
		closest := nsecClosestEncloser(qname, zoneName, typeBitmaps)
		nextCloser, err := nsec3NextCloser(qname, closest)
		if err != nil {
			return nil, err
		}
		wildcard := nsec3WildcardName(closest)
		if _, exists := typeBitmaps[wildcard]; exists {
			return nil, errors.New("dns: NXDOMAIN conflicts with an existing wildcard name")
		}
		if err := appendCover(nextCloser); err != nil {
			return nil, err
		}
		if err := appendCover(wildcard); err != nil {
			return nil, err
		}
		return proofs, nil
	}
	if _, exists := typeBitmaps[qname]; exists {
		if !bitmapDenies(qname) {
			return nil, errors.New("dns: NODATA conflicts with an existing record type")
		}
		if err := appendExact(qname); err != nil {
			return nil, err
		}
		return proofs, nil
	}
	closest := nsecClosestEncloser(qname, zoneName, typeBitmaps)
	wildcard := nsec3WildcardName(closest)
	if _, exists := typeBitmaps[wildcard]; !exists {
		return nil, errors.New("dns: NODATA has no existing wildcard owner")
	}
	if !bitmapDenies(wildcard) {
		return nil, errors.New("dns: wildcard NODATA conflicts with an existing record type")
	}
	nextCloser, err := nsec3NextCloser(qname, closest)
	if err != nil {
		return nil, err
	}
	if err := appendExact(wildcard); err != nil {
		return nil, err
	}
	if err := appendCover(nextCloser); err != nil {
		return nil, err
	}
	return proofs, nil
}

func appendNSECDenialProofs(answer *mdns.Msg, records []storedRR, zone Zone, qname string, qtype uint16, rcode int) error {
	if zone.NSEC3 {
		return errors.New("dns: NSEC proof mode is not configured for this zone")
	}
	proofs, err := nsecDenialProofs(records, zone, qname, qtype, rcode)
	if err != nil {
		return err
	}
	for _, proof := range proofs {
		answer.Ns = append(answer.Ns, mdns.Copy(proof))
	}
	return nil
}

func appendDNSSECDenialProofs(answer *mdns.Msg, records []storedRR, zone Zone, qname string, qtype uint16, rcode int) error {
	if zone.NSEC3 {
		return appendNSEC3DenialProofs(answer, records, zone, qname, qtype, rcode)
	}
	return appendNSECDenialProofs(answer, records, zone, qname, qtype, rcode)
}

func nsecWildcardProof(records []storedRR, zone Zone, qname, wildcard string) (*mdns.NSEC, error) {
	chain, _, err := nsecChain(records, zone)
	if err != nil {
		return nil, err
	}
	closest := strings.TrimPrefix(strings.ToLower(wildcard), "*.")
	if closest == "" {
		closest = "."
	}
	nextCloser, err := nsec3NextCloser(qname, closest)
	if err != nil {
		return nil, err
	}
	for _, rr := range chain {
		if !strings.EqualFold(rr.Hdr.Name, nextCloser) && nsecCovers(rr.Hdr.Name, rr.NextDomain, nextCloser) {
			return rr, nil
		}
	}
	return nil, fmt.Errorf("dns: wildcard next-closer NSEC proof missing for %q", nextCloser)
}

func nsecCovers(owner, next, name string) bool {
	ownerName := mdns.CanonicalName(owner)
	nextName := mdns.CanonicalName(next)
	queryName := mdns.CanonicalName(name)
	ownerBeforeNext := canonicalNameLess(ownerName, nextName)
	ownerBeforeQuery := canonicalNameLess(ownerName, queryName)
	queryBeforeNext := canonicalNameLess(queryName, nextName)
	if ownerName == nextName {
		return queryName != ownerName
	}
	if !ownerBeforeNext {
		return ownerBeforeQuery || queryBeforeNext
	}
	return ownerBeforeQuery && queryBeforeNext
}

func canonicalNameLess(left, right string) bool {
	leftLabels := strings.Split(strings.TrimSuffix(strings.ToLower(left), "."), ".")
	rightLabels := strings.Split(strings.TrimSuffix(strings.ToLower(right), "."), ".")
	if leftLabels[0] == "" {
		leftLabels = nil
	}
	if rightLabels[0] == "" {
		rightLabels = nil
	}
	for li, ri := len(leftLabels)-1, len(rightLabels)-1; li >= 0 && ri >= 0; li, ri = li-1, ri-1 {
		if leftLabels[li] != rightLabels[ri] {
			return leftLabels[li] < rightLabels[ri]
		}
	}
	return len(leftLabels) < len(rightLabels)
}

func nsecClosestEncloser(qname, zoneName string, names map[string][]uint16) string {
	for name := qname; name != "" && mdns.IsSubDomain(zoneName, name); name = parentName(name) {
		if _, exists := names[name]; exists {
			return name
		}
		if name == zoneName {
			break
		}
	}
	return zoneName
}
