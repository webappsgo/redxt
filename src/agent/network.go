package main

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/webappsgo/redxt/src/urlvars"
)

var agentPublicAddressCache struct {
	sync.Mutex
	addresses []string
	updatedAt time.Time
}

func currentAgentNetworkAddresses() ([]string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	addresses := make([]string, 0)
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		ifaceAddresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range ifaceAddresses {
			ip, ok := canonicalAgentInterfaceAddress(address.String())
			if !ok {
				continue
			}
			addresses = append(addresses, ip)
		}
	}
	slices.Sort(addresses)
	return slices.Compact(addresses), nil
}

func canonicalAgentInterfaceAddress(value string) (string, bool) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return "", false
	}
	address := prefix.Addr().Unmap()
	if !address.IsValid() || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() {
		return "", false
	}
	return address.String(), true
}

func currentAgentPublicAddresses() []string {
	agentPublicAddressCache.Lock()
	defer agentPublicAddressCache.Unlock()
	if time.Since(agentPublicAddressCache.updatedAt) < 12*time.Hour {
		return slices.Clone(agentPublicAddressCache.addresses)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ipv4, ipv6 := urlvars.DiscoverPublicIPs(ctx)
	return refreshAgentPublicAddressCache(ipv4, ipv6, time.Now())
}

func refreshAgentPublicAddressCache(ipv4, ipv6 string, updatedAt time.Time) []string {
	addresses := make([]string, 0, 2)
	if ipv4 != "" {
		addresses = append(addresses, ipv4)
	}
	if ipv6 != "" {
		addresses = append(addresses, ipv6)
	}
	agentPublicAddressCache.addresses = addresses
	agentPublicAddressCache.updatedAt = updatedAt
	return slices.Clone(agentPublicAddressCache.addresses)
}
