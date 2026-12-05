// Package blocklist parses downloaded IP and domain feeds and provides an
// immutable matcher for request and DNS policy checks.
package blocklist

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	TypeIP     = "ip"
	TypeDomain = "domain"

	FormatAuto  = "auto"
	FormatPlain = "plain"
	FormatCIDR  = "cidr"
	FormatHosts = "hosts"
)

// ParseOptions describes the declared feed type and line format. Trusted
// ranges are excluded from IP feeds so a downloaded source cannot block a
// trusted proxy or local network.
type ParseOptions struct {
	Type          string
	Format        string
	TrustedRanges []netip.Prefix
}

// Entry is one normalized IP range or domain rule.
type Entry struct {
	Prefix   netip.Prefix
	Domain   string
	Wildcard bool
}

// ParseResult reports valid entries and ignored invalid or unsafe lines.
type ParseResult struct {
	Entries []Entry
	Skipped int
}

// Parse reads one source. A source with no usable entries is rejected so a
// caller can retain its previous good copy.
func Parse(reader io.Reader, opts ParseOptions) (ParseResult, error) {
	if reader == nil {
		return ParseResult{}, errors.New("blocklist reader is nil")
	}
	if opts.Type != TypeIP && opts.Type != TypeDomain {
		return ParseResult{}, fmt.Errorf("unsupported blocklist type %q", opts.Type)
	}
	if opts.Format == "" {
		opts.Format = FormatAuto
	}
	if opts.Format != FormatAuto && opts.Format != FormatPlain && opts.Format != FormatCIDR && opts.Format != FormatHosts {
		return ParseResult{}, fmt.Errorf("unsupported blocklist format %q", opts.Format)
	}
	if opts.Type == TypeDomain && (opts.Format == FormatCIDR || opts.Format == FormatHosts) {
		return ParseResult{}, errors.New("cidr and hosts formats require IP blocklists")
	}

	result := ParseResult{}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		entry, ok := parseLine(line, opts)
		if !ok {
			result.Skipped++
			continue
		}
		result.Entries = append(result.Entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return ParseResult{}, fmt.Errorf("read blocklist: %w", err)
	}
	if len(result.Entries) == 0 {
		return result, errors.New("blocklist contains no valid entries")
	}
	return result, nil
}

func parseLine(line string, opts ParseOptions) (Entry, bool) {
	line = trimComment(line)
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return Entry{}, false
	}
	if opts.Type == TypeDomain {
		domain := fields[0]
		wildcard := strings.HasPrefix(domain, "*.")
		if wildcard {
			domain = strings.TrimPrefix(domain, "*.")
		}
		domain, ok := normalizeDomain(domain)
		if !ok || wildcard && isPublicSuffix(domain) {
			return Entry{}, false
		}
		return Entry{Domain: domain, Wildcard: wildcard}, true
	}

	lineFormat := opts.Format
	if lineFormat == FormatAuto {
		lineFormat = FormatPlain
		if _, err := netip.ParsePrefix(fields[0]); err == nil {
			lineFormat = FormatCIDR
		}
		if len(fields) > 1 {
			if _, err := netip.ParseAddr(fields[0]); err == nil {
				lineFormat = FormatHosts
			}
		}
	}
	if lineFormat == FormatHosts {
		if _, err := netip.ParseAddr(fields[0]); err != nil {
			return Entry{}, false
		}
	} else if lineFormat == FormatCIDR && strings.Contains(fields[0], "/") {
		// A CIDR source accepts both network prefixes and single addresses.
	} else if lineFormat != FormatPlain && lineFormat != FormatCIDR {
		return Entry{}, false
	}

	prefix, ok := parsePrefix(fields[0])
	if !ok || excludedPrefix(prefix, opts.TrustedRanges) {
		return Entry{}, false
	}
	return Entry{Prefix: prefix}, true
}

func parsePrefix(value string) (netip.Prefix, bool) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked(), true
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

func excludedPrefix(candidate netip.Prefix, trusted []netip.Prefix) bool {
	blocked := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
		"::/128", "::1/128", "fc00::/7", "fe80::/10",
	}
	for _, value := range blocked {
		reserved := netip.MustParsePrefix(value)
		if prefixesOverlap(candidate, reserved) {
			return true
		}
	}
	for _, prefix := range trusted {
		if prefix.IsValid() && prefixesOverlap(candidate, prefix.Masked()) {
			return true
		}
	}
	return false
}

func prefixesOverlap(a, b netip.Prefix) bool {
	if !a.IsValid() || !b.IsValid() || a.Addr().Is4() != b.Addr().Is4() {
		return false
	}
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

func trimComment(line string) string {
	for _, marker := range []byte{'#', ';'} {
		if index := strings.IndexByte(line, marker); index >= 0 {
			line = line[:index]
		}
	}
	return strings.TrimSpace(line)
}

func normalizeDomain(value string) (string, bool) {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if value == "" || strings.ContainsAny(value, "/:@[]") {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil || len(ascii) > 253 {
		return "", false
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				return "", false
			}
		}
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return "", false
	}
	return ascii, true
}

func isPublicSuffix(domain string) bool {
	_, err := publicsuffix.EffectiveTLDPlusOne(domain)
	return err != nil
}

// Matcher is immutable after construction and safe for concurrent reads.
type Matcher struct {
	ipRanges []netip.Prefix
	exact    map[string]struct{}
	wildcard map[string]struct{}
}

// NewMatcher builds an immutable matcher from normalized parse results.
func NewMatcher(entries []Entry) *Matcher {
	m := &Matcher{exact: make(map[string]struct{}), wildcard: make(map[string]struct{})}
	for _, entry := range entries {
		if entry.Prefix.IsValid() {
			m.ipRanges = append(m.ipRanges, entry.Prefix.Masked())
		} else if entry.Domain != "" {
			if entry.Wildcard {
				m.wildcard[entry.Domain] = struct{}{}
			} else {
				m.exact[entry.Domain] = struct{}{}
			}
		}
	}
	return m
}

// MatchIP reports whether an address is covered by an IP source.
func (m *Matcher) MatchIP(value string) bool {
	_, ok := m.MatchIPPrefixString(value)
	return ok
}

func (m *Matcher) MatchIPPrefixString(value string) (netip.Prefix, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Prefix{}, false
	}
	return m.MatchIPPrefix(addr)
}

func (m *Matcher) MatchIPPrefix(addr netip.Addr) (netip.Prefix, bool) {
	if m == nil {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	var best netip.Prefix
	for _, prefix := range m.ipRanges {
		if prefix.Contains(addr) && (!best.IsValid() || prefix.Bits() > best.Bits()) {
			best = prefix
		}
	}
	return best, best.IsValid()
}

// MatchDomain normalizes a request target and matches exact rules or
// wildcard rules at label boundaries. IP literals are never domain matches.
func (m *Matcher) MatchDomain(value string) bool {
	if m == nil {
		return false
	}
	domain := normalizeTargetHost(value)
	if domain == "" {
		return false
	}
	if _, ok := m.exact[domain]; ok {
		return true
	}
	for suffix := range m.wildcard {
		if strings.HasSuffix(domain, "."+suffix) && domain != suffix {
			return true
		}
	}
	return false
}

func normalizeTargetHost(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		// Parse URLs so userinfo, ports, and paths cannot affect the host.
		start := strings.Index(value, "://") + 3
		value = value[start:]
		if end := strings.IndexAny(value, "/?#"); end >= 0 {
			value = value[:end]
		}
	}
	if at := strings.LastIndexByte(value, '@'); at >= 0 {
		value = value[at+1:]
	}
	if address, err := netip.ParseAddrPort(value); err == nil && address.Addr().IsValid() {
		return ""
	}
	if addr, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil && addr.IsValid() {
		return ""
	}
	if strings.Contains(value, "]") {
		return ""
	}
	if strings.Count(value, ":") == 1 {
		host, port, _ := strings.Cut(value, ":")
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return ""
		}
		value = host
	} else if strings.Contains(value, ":") {
		return ""
	}
	domain, ok := normalizeDomain(value)
	if !ok {
		return ""
	}
	return domain
}
