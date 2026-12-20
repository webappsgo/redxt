package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

const (
	rootHintsInterval     = 30 * 24 * time.Hour
	rootPrimeTimeout      = 10 * time.Second
	rootPrimeQueryTimeout = 2 * time.Second
	rootPrimeUDPSize      = 1232
)

var ErrInvalidRootHints = errors.New("dns: invalid root hints")

const builtinRootHints = `
. 3600000 NS A.ROOT-SERVERS.NET.
A.ROOT-SERVERS.NET. 3600000 A 198.41.0.4
A.ROOT-SERVERS.NET. 3600000 AAAA 2001:503:ba3e::2:30
. 3600000 NS B.ROOT-SERVERS.NET.
B.ROOT-SERVERS.NET. 3600000 A 170.247.170.2
B.ROOT-SERVERS.NET. 3600000 AAAA 2801:1b8:10::b
. 3600000 NS C.ROOT-SERVERS.NET.
C.ROOT-SERVERS.NET. 3600000 A 192.33.4.12
C.ROOT-SERVERS.NET. 3600000 AAAA 2001:500:2::c
. 3600000 NS D.ROOT-SERVERS.NET.
D.ROOT-SERVERS.NET. 3600000 A 199.7.91.13
D.ROOT-SERVERS.NET. 3600000 AAAA 2001:500:2d::d
. 3600000 NS E.ROOT-SERVERS.NET.
E.ROOT-SERVERS.NET. 3600000 A 192.203.230.10
E.ROOT-SERVERS.NET. 3600000 AAAA 2001:500:a8::e
. 3600000 NS F.ROOT-SERVERS.NET.
F.ROOT-SERVERS.NET. 3600000 A 192.5.5.241
F.ROOT-SERVERS.NET. 3600000 AAAA 2001:500:2f::f
. 3600000 NS G.ROOT-SERVERS.NET.
G.ROOT-SERVERS.NET. 3600000 A 192.112.36.4
G.ROOT-SERVERS.NET. 3600000 AAAA 2001:500:12::d0d
. 3600000 NS H.ROOT-SERVERS.NET.
H.ROOT-SERVERS.NET. 3600000 A 198.97.190.53
H.ROOT-SERVERS.NET. 3600000 AAAA 2001:500:1::53
. 3600000 NS I.ROOT-SERVERS.NET.
I.ROOT-SERVERS.NET. 3600000 A 192.36.148.17
I.ROOT-SERVERS.NET. 3600000 AAAA 2001:7fe::53
. 3600000 NS J.ROOT-SERVERS.NET.
J.ROOT-SERVERS.NET. 3600000 A 192.58.128.30
J.ROOT-SERVERS.NET. 3600000 AAAA 2001:503:c27::2:30
. 3600000 NS K.ROOT-SERVERS.NET.
K.ROOT-SERVERS.NET. 3600000 A 193.0.14.129
K.ROOT-SERVERS.NET. 3600000 AAAA 2001:7fd::1
. 3600000 NS L.ROOT-SERVERS.NET.
L.ROOT-SERVERS.NET. 3600000 A 199.7.83.42
L.ROOT-SERVERS.NET. 3600000 AAAA 2001:500:9f::42
. 3600000 NS M.ROOT-SERVERS.NET.
M.ROOT-SERVERS.NET. 3600000 A 202.12.27.33
M.ROOT-SERVERS.NET. 3600000 AAAA 2001:dc3::35
`

// RootServer is one root nameserver and its bootstrap addresses.
type RootServer struct {
	Name      string
	Addresses []netip.Addr
}

type rootDNSExchange func(context.Context, *mdns.Msg, netip.Addr) (*mdns.Msg, error)

// RootHintsManager retains the last usable set while priming from root servers.
type RootHintsManager struct {
	mu              sync.RWMutex
	refreshMu       sync.Mutex
	servers         []RootServer
	rootZone        *RootZone
	rootZoneRetryAt time.Time
	refreshed       time.Time
	interval        time.Duration
	now             func() time.Time
	exchange        rootDNSExchange
	anchors         []*mdns.DS
	fetchRootZone   func(context.Context) (*RootZone, error)
}

// NewRootHintsManager starts from a usable built-in set and primes it monthly
// with DNSSEC-validated root NS and DNSKEY responses.
func NewRootHintsManager() *RootHintsManager {
	servers, _ := ParseRootHints([]byte(builtinRootHints))
	manager := &RootHintsManager{servers: servers, interval: rootHintsInterval, now: time.Now,
		exchange: exchangeRootDNS, anchors: DefaultRootTrustAnchors()}
	manager.fetchRootZone = func(ctx context.Context) (*RootZone, error) {
		return fetchAndValidateRootZone(ctx, manager.anchors, manager.currentTime())
	}
	return manager
}

// Servers returns an immutable copy of the currently usable hints.
func (m *RootHintsManager) Servers() []RootServer {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneRootServers(m.servers)
}

// Refresh performs RFC 8109 root priming and publishes only an authenticated
// root NS set with usable addresses. Failure leaves the last good set intact.
func (m *RootHintsManager) Refresh(ctx context.Context) error {
	if m == nil || m.exchange == nil {
		return ErrInvalidRootHints
	}
	primeCtx, cancel := context.WithTimeout(ctx, rootPrimeTimeout)
	defer cancel()
	return m.prime(primeCtx)
}

// RefreshIfDue refreshes after the monthly interval or before the first
// successful network refresh.
func (m *RootHintsManager) RefreshIfDue(ctx context.Context) error {
	if m == nil {
		return ErrInvalidRootHints
	}
	m.mu.RLock()
	due := m.refreshed.IsZero() || !m.now().Before(m.refreshed.Add(m.interval))
	m.mu.RUnlock()
	var failures []error
	if due {
		if err := m.Refresh(ctx); err != nil {
			failures = append(failures, err)
		}
	}
	if err := m.refreshRootZoneIfDue(ctx); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

func (m *RootHintsManager) prime(ctx context.Context) error {
	servers := m.Servers()
	now := m.now().UTC()
	var lastErr error
	for _, server := range servers {
		for _, address := range server.Addresses {
			nsResponse, err := m.queryRoot(ctx, address, mdns.TypeNS)
			if err != nil {
				lastErr = err
				continue
			}
			keyResponse, err := m.queryRoot(ctx, address, mdns.TypeDNSKEY)
			if err != nil {
				lastErr = err
				continue
			}
			rootKeys, keySignatures := rootDNSKEYAnswer(keyResponse)
			if err := validateRootDNSKEYSetWithAnchors(rootKeys, keySignatures, m.anchors, now); err != nil {
				lastErr = fmt.Errorf("dns: validate primed root DNSKEY set: %w", err)
				continue
			}
			nsRecords, nsSignatures, err := rootNSAnswer(nsResponse)
			if err != nil {
				lastErr = err
				continue
			}
			if err := ValidateRRSet(nsRecords, nsSignatures, rootKeys, now); err != nil {
				lastErr = fmt.Errorf("dns: validate primed root NS set: %w", err)
				continue
			}
			primed, err := rootServersFromPriming(nsResponse, nsRecords, servers)
			if err != nil {
				lastErr = err
				continue
			}
			m.mu.Lock()
			m.servers = primed
			m.refreshed = now
			m.mu.Unlock()
			return nil
		}
	}
	if lastErr == nil {
		lastErr = ErrInvalidRootHints
	}
	return fmt.Errorf("dns: root priming failed; retaining last usable hints: %w", lastErr)
}

func (m *RootHintsManager) queryRoot(ctx context.Context, address netip.Addr, qtype uint16) (*mdns.Msg, error) {
	request := new(mdns.Msg)
	request.SetQuestion(".", qtype)
	request.RecursionDesired = false
	request.SetEdns0(rootPrimeUDPSize, true)
	queryCtx, cancel := context.WithTimeout(ctx, rootPrimeQueryTimeout)
	defer cancel()
	response, err := m.exchange(queryCtx, request, address)
	if err != nil {
		return nil, err
	}
	if response == nil || response.Rcode != mdns.RcodeSuccess || !response.Authoritative || response.Truncated {
		return nil, ErrInvalidRootHints
	}
	return response, nil
}

func exchangeRootDNS(ctx context.Context, request *mdns.Msg, address netip.Addr) (*mdns.Msg, error) {
	server := net.JoinHostPort(address.String(), "53")
	client := &mdns.Client{Net: "udp", Timeout: rootPrimeQueryTimeout}
	response, _, err := client.ExchangeContext(ctx, request, server)
	if err != nil {
		return nil, err
	}
	if response != nil && response.Truncated {
		client.Net = "tcp"
		response, _, err = client.ExchangeContext(ctx, request, server)
	}
	return response, err
}

func rootDNSKEYAnswer(response *mdns.Msg) ([]*mdns.DNSKEY, []*mdns.RRSIG) {
	var keys []*mdns.DNSKEY
	var signatures []*mdns.RRSIG
	for _, record := range response.Answer {
		switch value := record.(type) {
		case *mdns.DNSKEY:
			keys = append(keys, value)
		case *mdns.RRSIG:
			if value.TypeCovered == mdns.TypeDNSKEY {
				signatures = append(signatures, value)
			}
		}
	}
	return keys, signatures
}

func rootNSAnswer(response *mdns.Msg) ([]mdns.RR, []*mdns.RRSIG, error) {
	var records []mdns.RR
	var signatures []*mdns.RRSIG
	for _, record := range response.Answer {
		header := record.Header()
		if header == nil || !strings.EqualFold(mdns.CanonicalName(header.Name), ".") || header.Class != mdns.ClassINET {
			continue
		}
		switch value := record.(type) {
		case *mdns.NS:
			records = append(records, value)
		case *mdns.RRSIG:
			if value.TypeCovered == mdns.TypeNS {
				signatures = append(signatures, value)
			}
		}
	}
	if len(records) != 13 {
		return nil, nil, ErrInvalidRootHints
	}
	return records, signatures, nil
}

func rootServersFromPriming(response *mdns.Msg, records []mdns.RR, previous []RootServer) ([]RootServer, error) {
	servers := make(map[string]map[netip.Addr]struct{}, 13)
	for _, record := range records {
		ns, ok := record.(*mdns.NS)
		if !ok {
			return nil, ErrInvalidRootHints
		}
		name := strings.ToLower(mdns.CanonicalName(ns.Ns))
		if !validRootServerName(name) || servers[name] != nil {
			return nil, ErrInvalidRootHints
		}
		servers[name] = make(map[netip.Addr]struct{})
	}
	for _, record := range response.Extra {
		switch value := record.(type) {
		case *mdns.A:
			name := strings.ToLower(mdns.CanonicalName(value.Hdr.Name))
			if servers[name] != nil {
				if address, ok := netip.AddrFromSlice(value.A); ok && address.IsValid() && !address.IsUnspecified() && !address.IsMulticast() {
					servers[name][address.Unmap()] = struct{}{}
				}
			}
		case *mdns.AAAA:
			name := strings.ToLower(mdns.CanonicalName(value.Hdr.Name))
			if servers[name] != nil {
				if address, ok := netip.AddrFromSlice(value.AAAA); ok && address.IsValid() && !address.IsUnspecified() && !address.IsMulticast() {
					servers[name][address] = struct{}{}
				}
			}
		}
	}
	for _, server := range previous {
		if addresses := servers[server.Name]; addresses != nil {
			for _, address := range server.Addresses {
				addresses[address] = struct{}{}
			}
		}
	}
	result := make([]RootServer, 0, len(servers))
	for name, addresses := range servers {
		if len(addresses) == 0 {
			return nil, ErrInvalidRootHints
		}
		server := RootServer{Name: name}
		for address := range addresses {
			server.Addresses = append(server.Addresses, address)
		}
		sort.Slice(server.Addresses, func(i, j int) bool { return server.Addresses[i].Less(server.Addresses[j]) })
		result = append(result, server)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

// ParseRootHints accepts a BIND master file with all 13 root nameservers and
// at least one usable address for each server.
func ParseRootHints(data []byte) ([]RootServer, error) {
	servers := make(map[string]map[netip.Addr]struct{})
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
		if line == "" {
			continue
		}
		rr, err := mdns.NewRR(line)
		if err != nil {
			return nil, fmt.Errorf("%w: parse record", ErrInvalidRootHints)
		}
		switch record := rr.(type) {
		case *mdns.NS:
			if !strings.EqualFold(mdns.CanonicalName(record.Hdr.Name), ".") {
				return nil, ErrInvalidRootHints
			}
			name := strings.ToLower(mdns.CanonicalName(record.Ns))
			if !validRootServerName(name) {
				return nil, ErrInvalidRootHints
			}
			if servers[name] == nil {
				servers[name] = make(map[netip.Addr]struct{})
			}
		case *mdns.A:
			name := strings.ToLower(mdns.CanonicalName(record.Hdr.Name))
			if validRootServerName(name) && servers[name] != nil {
				if addr, ok := netip.AddrFromSlice(record.A); ok {
					servers[name][addr.Unmap()] = struct{}{}
				}
			}
		case *mdns.AAAA:
			name := strings.ToLower(mdns.CanonicalName(record.Hdr.Name))
			if validRootServerName(name) && servers[name] != nil {
				if addr, ok := netip.AddrFromSlice(record.AAAA); ok {
					servers[name][addr] = struct{}{}
				}
			}
		}
	}
	if len(servers) != 13 {
		return nil, ErrInvalidRootHints
	}
	result := make([]RootServer, 0, len(servers))
	for name, addresses := range servers {
		if len(addresses) == 0 {
			return nil, ErrInvalidRootHints
		}
		root := RootServer{Name: name}
		for addr := range addresses {
			root.Addresses = append(root.Addresses, addr)
		}
		sort.Slice(root.Addresses, func(i, j int) bool { return root.Addresses[i].Less(root.Addresses[j]) })
		result = append(result, root)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

func validRootServerName(name string) bool {
	if len(name) != len("a.root-servers.net.") || !strings.HasSuffix(name, ".root-servers.net.") {
		return false
	}
	label := strings.TrimSuffix(name, ".root-servers.net.")
	return len(label) == 1 && label[0] >= 'a' && label[0] <= 'm'
}

func cloneRootServers(servers []RootServer) []RootServer {
	result := make([]RootServer, len(servers))
	for i, server := range servers {
		result[i] = RootServer{Name: server.Name, Addresses: append([]netip.Addr(nil), server.Addresses...)}
	}
	return result
}
