package tftp

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	allAlias     = "all"
	privateAlias = "private"
)

// SourcePolicy decides whether a client address may request TFTP files.
type SourcePolicy struct {
	all              bool
	networks         []*net.IPNet
	expiring         map[string]time.Time
	expiringNetworks []expiringNetwork
}

// TimedAddress is a dynamically authorized client IP with a bounded lifetime.
type TimedAddress struct {
	Address   string
	ExpiresAt time.Time
}

// TimedNetwork is a dynamically authorized client CIDR bound to one
// agent/site/interface assignment and its heartbeat freshness.
type TimedNetwork struct {
	Network       string
	AgentID       string
	SiteID        string
	InterfaceName string
	ExpiresAt     time.Time
}

type expiringNetwork struct {
	network *net.IPNet
	TimedNetwork
}

// DefaultSourcePolicy permits RFC 1918 IPv4 and IPv6 unique-local clients.
func DefaultSourcePolicy() SourcePolicy {
	policy, _ := ParseSourcePolicy([]string{privateAlias})
	return policy
}

// ParseSourcePolicy parses the private and all aliases or a list of IPs/CIDRs.
// An empty list selects the default private ranges.
func ParseSourcePolicy(entries []string) (SourcePolicy, error) {
	normalized := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry != "" {
			normalized = append(normalized, entry)
		}
	}
	if len(normalized) == 0 {
		return privateSourcePolicy(), nil
	}
	if len(normalized) == 1 {
		switch strings.ToLower(normalized[0]) {
		case allAlias:
			return SourcePolicy{all: true}, nil
		case privateAlias:
			return privateSourcePolicy(), nil
		}
	}

	policy := SourcePolicy{networks: make([]*net.IPNet, 0, len(normalized))}
	seen := make(map[string]struct{}, len(normalized))
	for _, entry := range normalized {
		if strings.EqualFold(entry, allAlias) || strings.EqualFold(entry, privateAlias) {
			return SourcePolicy{}, fmt.Errorf("TFTP source alias %q must be the only entry", entry)
		}
		network, err := parseNetwork(entry)
		if err != nil {
			return SourcePolicy{}, err
		}
		canonical := network.String()
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}
		policy.networks = append(policy.networks, network)
	}
	return policy, nil
}

// Allows reports whether ip is covered by the policy.
func (p SourcePolicy) Allows(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if p.all {
		return true
	}
	for _, network := range p.networks {
		if network.Contains(ip) {
			return true
		}
	}
	now := time.Now()
	for _, item := range p.expiringNetworks {
		if !now.Before(item.ExpiresAt) {
			continue
		}
		if item.network.Contains(ip) {
			return true
		}
	}
	address := canonicalIP(ip)
	if expiresAt, ok := p.expiring[address]; ok && time.Now().Before(expiresAt) {
		return true
	}
	return false
}

// WithExpiringAddresses returns a copy of policy with dynamically authorized
// unicast addresses that stop matching when their heartbeat freshness expires.
func WithExpiringAddresses(policy SourcePolicy, addresses []TimedAddress) (SourcePolicy, error) {
	if policy.all || len(addresses) == 0 {
		return policy, nil
	}
	copy := SourcePolicy{
		networks:         append([]*net.IPNet(nil), policy.networks...),
		expiring:         make(map[string]time.Time, len(policy.expiring)+len(addresses)),
		expiringNetworks: append([]expiringNetwork(nil), policy.expiringNetworks...),
	}
	for address, expiresAt := range policy.expiring {
		copy.expiring[address] = expiresAt
	}
	for _, item := range addresses {
		ip := net.ParseIP(strings.TrimSpace(item.Address))
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || item.ExpiresAt.IsZero() {
			return SourcePolicy{}, fmt.Errorf("invalid expiring TFTP source address %q", item.Address)
		}
		copy.expiring[canonicalIP(ip)] = item.ExpiresAt
	}
	return copy, nil
}

// WithExpiringNetworks adds separately retained client CIDRs for active relay
// assignments without merging them into the operator-configured policy.
func WithExpiringNetworks(policy SourcePolicy, networks []TimedNetwork) (SourcePolicy, error) {
	if policy.all || len(networks) == 0 {
		return policy, nil
	}
	copy := SourcePolicy{
		networks:         append([]*net.IPNet(nil), policy.networks...),
		expiring:         make(map[string]time.Time, len(policy.expiring)),
		expiringNetworks: append([]expiringNetwork(nil), policy.expiringNetworks...),
	}
	for address, expiresAt := range policy.expiring {
		copy.expiring[address] = expiresAt
	}
	for _, item := range networks {
		_, network, err := net.ParseCIDR(strings.TrimSpace(item.Network))
		if err != nil || item.AgentID == "" || item.SiteID == "" || item.InterfaceName == "" || item.ExpiresAt.IsZero() {
			return SourcePolicy{}, fmt.Errorf("invalid expiring TFTP relay network %q", item.Network)
		}
		item.Network = network.String()
		copy.expiringNetworks = append(copy.expiringNetworks, expiringNetwork{network: network, TimedNetwork: item})
	}
	return copy, nil
}

// NormalizeSourcePolicy returns the canonical mode and CIDRs for a policy.
func NormalizeSourcePolicy(entries []string) (string, []string, error) {
	normalized := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry != "" {
			normalized = append(normalized, entry)
		}
	}
	if len(normalized) == 0 || (len(normalized) == 1 && strings.EqualFold(normalized[0], privateAlias)) {
		return privateAlias, []string{}, nil
	}
	if len(normalized) == 1 && strings.EqualFold(normalized[0], allAlias) {
		return allAlias, []string{}, nil
	}
	policy, err := ParseSourcePolicy(normalized)
	if err != nil {
		return "", nil, err
	}
	cidrs := make([]string, 0, len(policy.networks))
	for _, network := range policy.networks {
		cidrs = append(cidrs, network.String())
	}
	sort.Strings(cidrs)
	return "custom", cidrs, nil
}

func privateSourcePolicy() SourcePolicy {
	return SourcePolicy{networks: []*net.IPNet{
		mustParseNetwork("10.0.0.0/8"),
		mustParseNetwork("172.16.0.0/12"),
		mustParseNetwork("192.168.0.0/16"),
		mustParseNetwork("fc00::/7"),
	}}
}

func parseNetwork(value string) (*net.IPNet, error) {
	if _, network, err := net.ParseCIDR(value); err == nil {
		return network, nil
	}
	if ip := net.ParseIP(value); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			return &net.IPNet{IP: ipv4, Mask: net.CIDRMask(32, 32)}, nil
		}
		return &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}, nil
	}
	return nil, fmt.Errorf("invalid TFTP source IP or CIDR %q", value)
}

func canonicalIP(ip net.IP) string {
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4.String()
	}
	return ip.To16().String()
}

func mustParseNetwork(value string) *net.IPNet {
	_, network, err := net.ParseCIDR(value)
	if err != nil {
		panic(err)
	}
	return network
}
