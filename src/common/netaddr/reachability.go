package netaddr

import "net/netip"

type specialPurposePrefix struct {
	prefix            netip.Prefix
	globallyReachable bool
}

var specialPurposePrefixes = []specialPurposePrefix{
	{netip.MustParsePrefix("0.0.0.0/8"), false},
	{netip.MustParsePrefix("100.64.0.0/10"), false},
	{netip.MustParsePrefix("192.0.0.0/24"), false},
	{netip.MustParsePrefix("192.0.0.0/29"), false},
	{netip.MustParsePrefix("192.0.0.8/32"), false},
	{netip.MustParsePrefix("192.0.0.9/32"), true},
	{netip.MustParsePrefix("192.0.0.10/32"), true},
	{netip.MustParsePrefix("192.0.0.170/31"), false},
	{netip.MustParsePrefix("192.0.2.0/24"), false},
	{netip.MustParsePrefix("192.31.196.0/24"), true},
	{netip.MustParsePrefix("192.52.193.0/24"), true},
	{netip.MustParsePrefix("192.88.99.0/24"), false},
	{netip.MustParsePrefix("192.175.48.0/24"), true},
	{netip.MustParsePrefix("198.18.0.0/15"), false},
	{netip.MustParsePrefix("198.51.100.0/24"), false},
	{netip.MustParsePrefix("203.0.113.0/24"), false},
	{netip.MustParsePrefix("240.0.0.0/4"), false},
	{netip.MustParsePrefix("255.255.255.255/32"), false},
	{netip.MustParsePrefix("64:ff9b:1::/48"), false},
	{netip.MustParsePrefix("100::/64"), false},
	{netip.MustParsePrefix("100:0:0:1::/64"), false},
	{netip.MustParsePrefix("2001::/23"), false},
	{netip.MustParsePrefix("2001:1::1/128"), true},
	{netip.MustParsePrefix("2001:1::2/128"), true},
	{netip.MustParsePrefix("2001:1::3/128"), true},
	{netip.MustParsePrefix("2001:2::/48"), false},
	{netip.MustParsePrefix("2001:3::/32"), true},
	{netip.MustParsePrefix("2001:4:112::/48"), true},
	{netip.MustParsePrefix("2001:10::/28"), false},
	{netip.MustParsePrefix("2001:20::/28"), true},
	{netip.MustParsePrefix("2001:30::/28"), true},
	{netip.MustParsePrefix("2001:db8::/32"), false},
	{netip.MustParsePrefix("2620:4f:8000::/48"), true},
	{netip.MustParsePrefix("3fff::/20"), false},
	{netip.MustParsePrefix("5f00::/16"), false},
	{netip.MustParsePrefix("fec0::/10"), false},
}

var wellKnownNAT64Prefix = netip.MustParsePrefix("64:ff9b::/96")

// IsGloballyReachable reports whether addr is globally reachable unicast,
// applying the most-specific IANA special-purpose prefix semantics.
func IsGloballyReachable(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if wellKnownNAT64Prefix.Contains(addr) {
		bytes := addr.As16()
		var ipv4 [4]byte
		copy(ipv4[:], bytes[12:])
		addr = netip.AddrFrom4(ipv4)
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	mostSpecificBits := -1
	globallyReachable := true
	for _, entry := range specialPurposePrefixes {
		if entry.prefix.Contains(addr) && entry.prefix.Bits() > mostSpecificBits {
			mostSpecificBits = entry.prefix.Bits()
			globallyReachable = entry.globallyReachable
		}
	}
	return globallyReachable
}
