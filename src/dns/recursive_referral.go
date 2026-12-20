package dns

import (
	"net/netip"
	"slices"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/webappsgo/redxt/src/common/netaddr"
)

type recursiveReferral struct {
	zone      string
	names     []string
	addresses []netip.Addr
}

func extractRecursiveReferral(response *mdns.Msg, queryName, parentZone string) (recursiveReferral, bool) {
	if response == nil || len(response.Answer) != 0 || response.Rcode != mdns.RcodeSuccess {
		return recursiveReferral{}, false
	}
	query, err := canonicalName(queryName)
	if err != nil {
		return recursiveReferral{}, false
	}
	parent, err := canonicalName(parentZone)
	if err != nil {
		return recursiveReferral{}, false
	}
	delegations := make(map[string][]string)
	for _, record := range response.Ns {
		ns, ok := record.(*mdns.NS)
		if !ok || ns.Hdr.Class != mdns.ClassINET {
			continue
		}
		zone, zoneErr := canonicalName(ns.Hdr.Name)
		name, nameErr := canonicalName(ns.Ns)
		if zoneErr != nil || nameErr != nil || zone == parent ||
			!mdns.IsSubDomain(parent, zone) || !mdns.IsSubDomain(zone, query) {
			continue
		}
		delegations[zone] = append(delegations[zone], name)
	}
	if len(delegations) == 0 {
		return recursiveReferral{}, false
	}
	zone := ""
	for candidate := range delegations {
		if zone == "" || mdns.CountLabel(candidate) > mdns.CountLabel(zone) {
			zone = candidate
		}
	}
	names := uniqueCanonicalNames(delegations[zone])
	if len(names) == 0 {
		return recursiveReferral{}, false
	}
	addresses := make([]netip.Addr, 0)
	for _, record := range response.Extra {
		if record == nil || record.Header() == nil || record.Header().Class != mdns.ClassINET {
			continue
		}
		target, targetErr := canonicalName(record.Header().Name)
		if targetErr != nil || !slices.Contains(names, target) || !mdns.IsSubDomain(zone, target) {
			continue
		}
		var address netip.Addr
		switch glue := record.(type) {
		case *mdns.A:
			parsed, ok := netip.AddrFromSlice(glue.A)
			if ok {
				address = parsed.Unmap()
			}
		case *mdns.AAAA:
			parsed, ok := netip.AddrFromSlice(glue.AAAA)
			if ok {
				address = parsed
			}
		default:
			continue
		}
		if address.IsValid() && netaddr.IsGloballyReachable(address) && !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
	}
	slices.SortFunc(addresses, func(left, right netip.Addr) int {
		return strings.Compare(left.String(), right.String())
	})
	return recursiveReferral{zone: zone, names: names, addresses: addresses}, true
}

func uniqueCanonicalNames(values []string) []string {
	names := make([]string, 0, len(values))
	for _, value := range values {
		name, err := canonicalName(value)
		if err == nil && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}
