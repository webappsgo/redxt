package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/webappsgo/redxt/src/dhcpv4"
	"github.com/webappsgo/redxt/src/dhcpv6"
)

type agentIPLookup func(context.Context, string, string) ([]net.IP, error)

func resolveAgentDHCPRelayUpstreams(ctx context.Context, primary string, lookup agentIPLookup) (*net.UDPAddr, *net.UDPAddr, []error) {
	parsed, err := url.Parse(strings.TrimSpace(primary))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil {
		return nil, nil, []error{fmt.Errorf("invalid primary server URL for DHCP relay")}
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIP
	}
	host := parsed.Hostname()
	ipv4, err4 := agentDHCPRelayAddress(ctx, lookup, host, "ip4", dhcpv4.DHCPServerPort)
	ipv6, err6 := agentDHCPRelayAddress(ctx, lookup, host, "ip6", dhcpv6.ServerPort)
	var errorsFound []error
	if err4 != nil {
		errorsFound = append(errorsFound, fmt.Errorf("resolve DHCPv4 primary: %w", err4))
	}
	if err6 != nil {
		errorsFound = append(errorsFound, fmt.Errorf("resolve DHCPv6 primary: %w", err6))
	}
	return ipv4, ipv6, errorsFound
}

func agentDHCPRelayAddress(ctx context.Context, lookup agentIPLookup, host, network string, port int) (*net.UDPAddr, error) {
	addresses, err := lookup(ctx, network, host)
	if err != nil {
		return nil, err
	}
	valid := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		parsed, ok := netip.AddrFromSlice(address)
		if !ok {
			continue
		}
		parsed = parsed.Unmap()
		if !parsed.IsValid() || parsed.IsUnspecified() || parsed.IsMulticast() || parsed.Is4() != (network == "ip4") {
			continue
		}
		valid = append(valid, parsed)
	}
	slices.SortFunc(valid, func(left, right netip.Addr) int { return left.Compare(right) })
	if len(valid) == 0 {
		return nil, nil
	}
	return &net.UDPAddr{IP: net.IP(valid[0].AsSlice()), Port: port}, nil
}
