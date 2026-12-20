package middleware

import (
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"

	"github.com/webappsgo/redxt/src/common/domain"
)

// equalFold reports whether a and b are equal under ASCII case folding.
// Header tokens, scheme names and cookie attributes are all ASCII, so
// the Unicode-aware comparison is neither needed nor wanted here.
func equalFold(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// remoteHost returns the bare host portion of the request's TCP peer
// address, with no proxy headers consulted.
func remoteHost(req *http.Request) string {
	if req == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(req.RemoteAddr)
	}
	return strings.TrimSpace(host)
}

// SplitDomains splits a comma-separated DOMAIN value into trimmed,
// lowercased hostnames, dropping empty entries. It is the input to the
// CORS allow-list resolution order's second tier.
func SplitDomains(raw string) []string {
	return domain.NormalizeList(raw)
}

// requestScheme reports the scheme the client used to reach this
// server: https when the connection terminated TLS here, http
// otherwise. Proxy headers are deliberately not consulted — the callers
// that need the forwarded scheme resolve it explicitly with their own
// trusted-proxy check.
func requestScheme(req *http.Request) string {
	if req != nil && req.TLS != nil {
		return "https"
	}
	return "http"
}

// matchesPathPrefix reports whether p is covered by pattern.
//
// A pattern containing a glob metacharacter is matched with path.Match
// against the whole path and against every leading segment prefix, so
// "/api/v1/webhooks/*" covers "/api/v1/webhooks/stripe/events" and not
// just its first segment. Any other pattern is a plain prefix match on
// segment boundaries, so "/server/auth" never matches "/server/authors".
func matchesPathPrefix(p, pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	if strings.ContainsAny(pattern, "*?[") {
		if ok, err := path.Match(pattern, p); err == nil && ok {
			return true
		}
		for i := len(p) - 1; i > 0; i-- {
			if p[i] != '/' {
				continue
			}
			if ok, err := path.Match(pattern, p[:i]); err == nil && ok {
				return true
			}
		}
		return false
	}
	if p == pattern {
		return true
	}
	return strings.HasPrefix(p, strings.TrimSuffix(pattern, "/")+"/")
}

// matchesAnyPath reports whether p is covered by any of the patterns.
func matchesAnyPath(p string, patterns []string) bool {
	for _, pattern := range patterns {
		if matchesPathPrefix(p, pattern) {
			return true
		}
	}
	return false
}

type cidrTrieNode struct {
	children [2]*cidrTrieNode
	terminal bool
}

// NewCIDRMatcher compiles a list of IPs and CIDR blocks into a prefix trie.
// A bare IP is treated as a single-address block. Lookup work is bounded by
// the address width instead of growing with the number of configured ranges.
func NewCIDRMatcher(entries []string) (func(ip string) bool, error) {
	var roots [2]*cidrTrieNode
	for _, raw := range entries {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			addr, addrErr := netip.ParseAddr(raw)
			if addrErr != nil {
				return nil, addrErr
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		addr := prefix.Addr()
		if addr.Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		family := 1
		if prefix.Addr().Is4() {
			family = 0
		}
		if roots[family] == nil {
			roots[family] = &cidrTrieNode{}
		}
		node := roots[family]
		for bit := 0; bit < prefix.Bits(); bit++ {
			branch := addressBit(prefix.Addr(), bit)
			if node.children[branch] == nil {
				node.children[branch] = &cidrTrieNode{}
			}
			node = node.children[branch]
		}
		node.terminal = true
	}

	return func(candidate string) bool {
		addr, err := netip.ParseAddr(strings.TrimSpace(candidate))
		if err != nil {
			return false
		}
		addr = addr.Unmap()
		family := 1
		if addr.Is4() {
			family = 0
		}
		node := roots[family]
		if node == nil {
			return false
		}
		if node.terminal {
			return true
		}
		for bit := 0; bit < addr.BitLen(); bit++ {
			node = node.children[addressBit(addr, bit)]
			if node == nil {
				return false
			}
			if node.terminal {
				return true
			}
		}
		return false
	}, nil
}

func addressBit(addr netip.Addr, bit int) uint8 {
	if addr.Is4() {
		bytes := addr.As4()
		return (bytes[bit/8] >> (7 - uint(bit%8))) & 1
	}
	bytes := addr.As16()
	return (bytes[bit/8] >> (7 - uint(bit%8))) & 1
}
