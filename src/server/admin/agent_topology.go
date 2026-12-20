package admin

import "net/netip"

// AgentPublicEgressDiffers reports whether the server and an agent discovered
// different public addresses for a family both can reach.
func AgentPublicEgressDiffers(serverIPv4, serverIPv6 string, agentAddresses []string) bool {
	agentIPv4, agentIPv6 := "", ""
	for _, value := range agentAddresses {
		address, err := netip.ParseAddr(value)
		if err != nil {
			continue
		}
		address = address.Unmap()
		if address.Is4() && agentIPv4 == "" {
			agentIPv4 = address.String()
		}
		if address.Is6() && agentIPv6 == "" {
			agentIPv6 = address.String()
		}
	}
	serverIPv4 = canonicalPublicAddress(serverIPv4, true)
	serverIPv6 = canonicalPublicAddress(serverIPv6, false)
	return (serverIPv4 != "" && agentIPv4 != "" && serverIPv4 != agentIPv4) ||
		(serverIPv6 != "" && agentIPv6 != "" && serverIPv6 != agentIPv6)
}

func canonicalPublicAddress(value string, ipv4 bool) string {
	address, err := netip.ParseAddr(value)
	if err != nil {
		return ""
	}
	address = address.Unmap()
	if ipv4 != address.Is4() {
		return ""
	}
	return address.String()
}
