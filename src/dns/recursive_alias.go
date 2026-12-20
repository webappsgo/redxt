package dns

import (
	"errors"
	"strings"

	mdns "github.com/miekg/dns"
)

const maxRecursiveAliasHops = 16

var ErrRecursiveAliasLoop = errors.New("dns: recursive alias loop or hop limit exceeded")

type recursiveAliasLookup func(mdns.Question) (*mdns.Msg, bool, error)

func followRecursiveAliases(question mdns.Question, response *mdns.Msg, secure bool,
	lookup recursiveAliasLookup) (*mdns.Msg, bool, error) {
	if response == nil || lookup == nil || question.Qtype == mdns.TypeANY {
		return response, secure, nil
	}
	if question.Qtype == mdns.TypeCNAME {
		_, synthetic, found := recursiveDNAMEAlias(question.Name, response.Answer)
		if !found {
			return response, secure, nil
		}
		result := response.Copy()
		result.Answer = append(result.Answer, synthetic)
		return result, secure, nil
	}
	result := response.Copy()
	answers := make([]mdns.RR, 0, len(result.Answer))
	seen := map[string]struct{}{mdns.CanonicalName(question.Name): {}}
	currentName := question.Name
	for hop := 0; hop < maxRecursiveAliasHops; hop++ {
		target, synthetic, found := recursiveAliasTarget(currentName, result.Answer)
		if !found {
			answers = append(answers, result.Answer...)
			result.Answer = answers
			return result, secure, nil
		}
		answers = append(answers, result.Answer...)
		if synthetic != nil {
			answers = append(answers, synthetic)
		}
		canonicalTarget := mdns.CanonicalName(target)
		if _, exists := seen[canonicalTarget]; exists {
			return nil, false, ErrRecursiveAliasLoop
		}
		seen[canonicalTarget] = struct{}{}
		targetQuestion := mdns.Question{Name: canonicalTarget, Qtype: question.Qtype, Qclass: question.Qclass}
		next, nextSecure, err := lookup(targetQuestion)
		if err != nil {
			return nil, false, err
		}
		if next == nil {
			return nil, false, ErrRecursiveResolution
		}
		secure = secure && nextSecure
		currentName = canonicalTarget
		result = next.Copy()
	}
	return nil, false, ErrRecursiveAliasLoop
}

func recursiveAliasTarget(name string, answers []mdns.RR) (string, mdns.RR, bool) {
	canonicalName := mdns.CanonicalName(name)
	for _, record := range answers {
		cname, ok := record.(*mdns.CNAME)
		if ok && strings.EqualFold(mdns.CanonicalName(cname.Hdr.Name), canonicalName) {
			return mdns.CanonicalName(cname.Target), nil, true
		}
	}
	return recursiveDNAMEAlias(canonicalName, answers)
}

func recursiveDNAMEAlias(canonicalName string, answers []mdns.RR) (string, mdns.RR, bool) {
	var closest *mdns.DNAME
	closestLabels := -1
	for _, record := range answers {
		dname, ok := record.(*mdns.DNAME)
		if !ok {
			continue
		}
		owner := mdns.CanonicalName(dname.Hdr.Name)
		if owner == canonicalName || !mdns.IsSubDomain(owner, canonicalName) {
			continue
		}
		labels := mdns.CountLabel(owner)
		if labels > closestLabels {
			closest, closestLabels = dname, labels
		}
	}
	if closest == nil {
		return "", nil, false
	}
	owner := mdns.CanonicalName(closest.Hdr.Name)
	target := strings.TrimSuffix(canonicalName, owner) + mdns.CanonicalName(closest.Target)
	if _, ok := mdns.IsDomainName(target); !ok {
		return "", nil, false
	}
	alias := &mdns.CNAME{Hdr: mdns.RR_Header{Name: canonicalName, Rrtype: mdns.TypeCNAME,
		Class: closest.Hdr.Class, Ttl: closest.Hdr.Ttl}, Target: target}
	return target, alias, true
}
