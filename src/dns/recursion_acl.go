package dns

import (
	"errors"
	"net/netip"
	"strings"
)

var ErrInvalidRecursionACL = errors.New("dns: invalid recursion ACL")

// RecursionACL permits RFC 1918 and IPv6 unique-local clients by default,
// plus any operator-configured networks.
type RecursionACL struct {
	allowAny bool
	prefixes []netip.Prefix
}

// NewRecursionACL creates a private-network-default ACL. The explicit "any"
// entry opens recursion to all clients and cannot be combined with CIDRs.
func NewRecursionACL(configured []string) (*RecursionACL, error) {
	acl := &RecursionACL{prefixes: []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}}
	for _, raw := range configured {
		value := strings.TrimSpace(raw)
		if strings.EqualFold(value, "any") {
			if len(configured) != 1 {
				return nil, ErrInvalidRecursionACL
			}
			acl.allowAny = true
			acl.prefixes = nil
			return acl, nil
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
			return nil, ErrInvalidRecursionACL
		}
		acl.prefixes = append(acl.prefixes, prefix)
	}
	return acl, nil
}

// Allows reports whether the address may use recursive resolution.
func (acl *RecursionACL) Allows(address netip.Addr) bool {
	if acl == nil || !address.IsValid() {
		return false
	}
	if acl.allowAny {
		return true
	}
	address = address.Unmap()
	for _, prefix := range acl.prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
