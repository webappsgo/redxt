package dns

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	mdns "github.com/miekg/dns"
)

func requestHasDNSSECOption(request *mdns.Msg) bool {
	if request == nil {
		return false
	}
	for _, extra := range request.Extra {
		if opt, ok := extra.(*mdns.OPT); ok && opt.Do() {
			return true
		}
	}
	return false
}

func sectionHasRRType(records []mdns.RR, rrType uint16) bool {
	for _, rr := range records {
		if rr.Header().Rrtype == rrType {
			return true
		}
	}
	return false
}

func nsec3Parameters(zone Zone) *mdns.NSEC3PARAM {
	return &mdns.NSEC3PARAM{
		Hdr:  mdns.RR_Header{Name: zone.Name, Rrtype: mdns.TypeNSEC3PARAM, Class: mdns.ClassINET, Ttl: zone.DefaultTTL},
		Hash: mdns.SHA1,
	}
}

func nsec3Chain(records []storedRR, zone Zone) ([]*mdns.NSEC3, map[string][]uint16, error) {
	zoneName, err := canonicalName(zone.Name)
	if err != nil {
		return nil, nil, err
	}
	typesByName := map[string]map[uint16]struct{}{zoneName: {
		mdns.TypeSOA: {}, mdns.TypeDNSKEY: {}, mdns.TypeCDS: {}, mdns.TypeCDNSKEY: {}, mdns.TypeNSEC3PARAM: {}, mdns.TypeRRSIG: {},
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
				typesByName[name] = make(map[uint16]struct{})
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

	type hashedOwner struct {
		name string
		hash string
	}
	owners := make([]hashedOwner, 0, len(typesByName))
	for name := range typesByName {
		hash := mdns.HashName(name, mdns.SHA1, 0, "")
		if hash == "" {
			return nil, nil, fmt.Errorf("dns: cannot hash NSEC3 owner %q", name)
		}
		owners = append(owners, hashedOwner{name: name, hash: hash})
	}
	sort.Slice(owners, func(i, j int) bool { return owners[i].hash < owners[j].hash })
	chain := make([]*mdns.NSEC3, 0, len(owners))
	for index, owner := range owners {
		next := owners[(index+1)%len(owners)].hash
		bitmap := make([]uint16, 0, len(typesByName[owner.name]))
		for rrType := range typesByName[owner.name] {
			bitmap = append(bitmap, rrType)
		}
		sort.Slice(bitmap, func(i, j int) bool { return bitmap[i] < bitmap[j] })
		chain = append(chain, &mdns.NSEC3{
			Hdr:  mdns.RR_Header{Name: owner.hash + "." + zoneName, Rrtype: mdns.TypeNSEC3, Class: mdns.ClassINET, Ttl: zone.DefaultTTL},
			Hash: mdns.SHA1, HashLength: 20, NextDomain: next, TypeBitMap: bitmap,
		})
	}
	return chain, func() map[string][]uint16 {
		result := make(map[string][]uint16, len(typesByName))
		for name, types := range typesByName {
			for rrType := range types {
				result[name] = append(result[name], rrType)
			}
			sort.Slice(result[name], func(i, j int) bool { return result[name][i] < result[name][j] })
		}
		return result
	}(), nil
}

func nsec3DenialProofs(records []storedRR, zone Zone, qname string, qtype uint16, rcode int) ([]*mdns.NSEC3, error) {
	chain, typeBitmaps, err := nsec3Chain(records, zone)
	if err != nil {
		return nil, err
	}
	zoneName, err := canonicalName(zone.Name)
	if err != nil {
		return nil, err
	}
	proofs := make([]*mdns.NSEC3, 0, 3)
	seen := make(map[string]struct{}, 3)
	appendExact := func(name string) error {
		for _, rr := range chain {
			if rr.Match(name) {
				if _, duplicate := seen[rr.Hdr.Name]; !duplicate {
					seen[rr.Hdr.Name] = struct{}{}
					proofs = append(proofs, rr)
				}
				return nil
			}
		}
		return fmt.Errorf("dns: exact NSEC3 proof missing for %q", name)
	}
	appendCover := func(name string) error {
		for _, rr := range chain {
			if !rr.Match(name) && rr.Cover(name) {
				if _, duplicate := seen[rr.Hdr.Name]; !duplicate {
					seen[rr.Hdr.Name] = struct{}{}
					proofs = append(proofs, rr)
				}
				return nil
			}
		}
		return fmt.Errorf("dns: covering NSEC3 proof missing for %q", name)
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
		closest := nsec3ClosestEncloser(qname, zoneName, typeBitmaps)
		nextCloser, err := nsec3NextCloser(qname, closest)
		if err != nil {
			return nil, err
		}
		wildcard := nsec3WildcardName(closest)
		if _, exists := typeBitmaps[wildcard]; exists {
			return nil, errors.New("dns: NXDOMAIN conflicts with an existing wildcard name")
		}
		if err := appendExact(closest); err != nil {
			return nil, err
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
	closest := nsec3ClosestEncloser(qname, zoneName, typeBitmaps)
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

func appendNSEC3DenialProofs(answer *mdns.Msg, records []storedRR, zone Zone, qname string, qtype uint16, rcode int) error {
	if !zone.NSEC3 {
		return errors.New("dns: denial proof mode is not supported for this zone")
	}
	proofs, err := nsec3DenialProofs(records, zone, qname, qtype, rcode)
	if err != nil {
		return err
	}
	for _, proof := range proofs {
		answer.Ns = append(answer.Ns, mdns.Copy(proof))
	}
	return nil
}

func nsec3WildcardProofs(records []storedRR, zone Zone, qname, wildcard string) ([]*mdns.NSEC3, error) {
	chain, _, err := nsec3Chain(records, zone)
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
		if !rr.Match(nextCloser) && rr.Cover(nextCloser) {
			return []*mdns.NSEC3{rr}, nil
		}
	}
	return nil, fmt.Errorf("dns: wildcard next-closer proof missing for %q", nextCloser)
}

func nsec3ClosestEncloser(qname, zoneName string, names map[string][]uint16) string {
	for name := parentName(qname); name != "" && mdns.IsSubDomain(zoneName, name); name = parentName(name) {
		if _, exists := names[name]; exists {
			return name
		}
		if name == zoneName {
			break
		}
	}
	return zoneName
}

func nsec3NextCloser(qname, closest string) (string, error) {
	nameLabels := mdns.SplitDomainName(qname)
	closestLabels := mdns.SplitDomainName(closest)
	if len(nameLabels) <= len(closestLabels) {
		return "", errors.New("dns: next-closer name is not below its encloser")
	}
	name := mdns.Fqdn(strings.Join(nameLabels[len(nameLabels)-len(closestLabels)-1:], "."))
	return canonicalName(name)
}

func nsec3WildcardName(closest string) string {
	if closest == "." {
		return "*."
	}
	return "*." + closest
}
