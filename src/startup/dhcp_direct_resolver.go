package startup

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"

	"github.com/webappsgo/redxt/src/database"
	"github.com/webappsgo/redxt/src/service"
)

type dhcpDirectBinding struct {
	orgID         int64
	scopeID       int64
	nodeID        string
	siteID        string
	interfaceName string
	serverAddress netip.Addr
	subnet        netip.Prefix
}

type dhcpInterfaceLookup func(int) (net.Interface, []net.Addr, error)

type dhcpDirectServerAssignment struct {
	NodeID        string `json:"node_id"`
	SiteID        string `json:"site_id"`
	InterfaceName string `json:"interface_name"`
	ServerAddress string `json:"server_address"`
}

func resolveDirectOrgDHCPv4(ctx context.Context, usersDB *database.DB, nodeID string, requestIP net.IP,
	requestPort, interfaceIndex int, localIP, destinationIP net.IP, lookup dhcpInterfaceLookup) (dhcpDirectBinding, error) {
	peer, ok := netip.AddrFromSlice(requestIP)
	if !ok {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	peer = peer.Unmap()
	if !peer.Is4() {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	destination, ok := netip.AddrFromSlice(destinationIP)
	if !ok {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	destination = destination.Unmap()
	if !destination.Is4() {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	var local netip.Addr
	if len(localIP) > 0 {
		local, ok = netip.AddrFromSlice(localIP)
		if !ok || !local.Is4() {
			local = local.Unmap()
			if !local.Is4() {
				return dhcpDirectBinding{}, service.ErrNotFound
			}
		}
	}
	binding, err := resolveDirectDHCPBinding(ctx, usersDB, "ipv4", nodeID, requestPort, interfaceIndex, local, destination, lookup)
	if err != nil {
		return dhcpDirectBinding{}, err
	}
	if !peer.IsUnspecified() && !binding.subnet.Contains(peer) {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	return binding, nil
}

func resolveDirectOrgDHCPv6(ctx context.Context, usersDB *database.DB, nodeID string, peerIP netip.Addr,
	requestPort, interfaceIndex int, localIP, destinationIP netip.Addr, lookup dhcpInterfaceLookup) (dhcpDirectBinding, error) {
	if !peerIP.IsValid() || !peerIP.Is6() || peerIP.Is4In6() || !destinationIP.IsValid() || !destinationIP.Is6() || destinationIP.Is4In6() {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	return resolveDirectDHCPBinding(ctx, usersDB, "ipv6", nodeID, requestPort, interfaceIndex,
		localIP, destinationIP, lookup)
}

func resolveDirectDHCPBinding(ctx context.Context, usersDB *database.DB, family, nodeID string,
	requestPort, interfaceIndex int, localIP, destinationIP netip.Addr, lookup dhcpInterfaceLookup) (dhcpDirectBinding, error) {
	expectedPort := 68
	if family == "ipv6" {
		expectedPort = 546
	}
	if usersDB == nil || strings.TrimSpace(nodeID) == "" || lookup == nil ||
		requestPort != expectedPort || !directDHCPDestinationAllowed(family, destinationIP) {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	if interfaceIndex < 1 {
		interfaceIndex = directDHCPInterfaceIndex(destinationIP)
	}
	if interfaceIndex < 1 {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	iface, addresses, err := lookup(interfaceIndex)
	if err != nil || iface.Index != interfaceIndex || iface.Name == "" || iface.Flags&net.FlagLoopback != 0 {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	rows, cancel, err := database.QueryContext(ctx, usersDB, database.TimeoutComplex,
		`SELECT id, org_id, subnet, server_assignments FROM org_dhcp_scopes WHERE enabled = 1 AND family = ?`, family)
	if err != nil {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	defer cancel()
	defer func() { _ = rows.Close() }()
	var match dhcpDirectBinding
	count := 0
	for rows.Next() {
		var scopeID, orgID int64
		var subnetText string
		var assignmentsJSON []byte
		if rows.Scan(&scopeID, &orgID, &subnetText, &assignmentsJSON) != nil {
			return dhcpDirectBinding{}, service.ErrNotFound
		}
		bindings, parseErr := parseDHCPDirectAssignments(assignmentsJSON, family, subnetText, orgID, scopeID)
		if parseErr != nil {
			continue
		}
		for _, binding := range bindings {
			if binding.nodeID != nodeID || binding.interfaceName != iface.Name || !dhcpAddressAssigned(addresses, binding.serverAddress) ||
				localIP.IsValid() && localIP.Unmap() != binding.serverAddress {
				continue
			}
			if family == "ipv4" && !directDHCPv4DestinationMatches(destinationIP, binding) {
				continue
			}
			if family == "ipv6" && !directDHCPv6DestinationMatches(destinationIP, binding) {
				continue
			}
			match = binding
			count++
		}
	}
	if rows.Err() != nil || count != 1 {
		return dhcpDirectBinding{}, service.ErrNotFound
	}
	return match, nil
}

func directDHCPInterfaceIndex(destination netip.Addr) int {
	if !destination.IsValid() || !destination.IsGlobalUnicast() || destination.IsLinkLocalUnicast() {
		return 0
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	matchedIndex := 0
	for _, iface := range interfaces {
		if iface.Index < 1 || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, addressErr := iface.Addrs()
		if addressErr != nil {
			continue
		}
		for _, address := range addresses {
			interfacePrefix, prefixErr := netip.ParsePrefix(address.String())
			interfaceAddress := netip.Addr{}
			if prefixErr == nil {
				interfaceAddress = interfacePrefix.Addr()
			} else {
				interfaceAddress, prefixErr = netip.ParseAddr(address.String())
				if prefixErr != nil {
					continue
				}
			}
			if interfaceAddress.Unmap() != destination.Unmap() {
				continue
			}
			if matchedIndex != 0 && matchedIndex != iface.Index {
				return 0
			}
			matchedIndex = iface.Index
		}
	}
	return matchedIndex
}

func parseDHCPDirectAssignments(raw []byte, family, subnetText string, orgID, scopeID int64) ([]dhcpDirectBinding, error) {
	var subnet netip.Prefix
	var err error
	if orgID < 1 || scopeID < 1 || len(raw) == 0 || len(raw) > 64<<10 {
		return nil, service.ErrNotFound
	}
	subnet, err = netip.ParsePrefix(subnetText)
	if err != nil || subnet != subnet.Masked() || family == "ipv4" && !subnet.Addr().Is4() ||
		family == "ipv6" && (!subnet.Addr().Is6() || subnet.Addr().Is4In6()) {
		return nil, service.ErrNotFound
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil || len(entries) > 256 {
		return nil, service.ErrNotFound
	}
	bindings := make([]dhcpDirectBinding, 0, len(entries))
	for _, entry := range entries {
		var assignment dhcpDirectServerAssignment
		decoder := json.NewDecoder(strings.NewReader(string(entry)))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&assignment) != nil || decoder.Decode(new(any)) != io.EOF ||
			assignment.NodeID == "" || assignment.SiteID == "" || assignment.InterfaceName == "" {
			return nil, service.ErrNotFound
		}
		address, parseErr := netip.ParseAddr(assignment.ServerAddress)
		if parseErr != nil || address.String() != assignment.ServerAddress || !address.IsGlobalUnicast() ||
			address.IsLinkLocalUnicast() || !sameDHCPAddressFamily(family, address) || !subnet.Contains(address) ||
			!usableDHCPScopeAddress(subnet, address) {
			return nil, service.ErrNotFound
		}
		bindings = append(bindings, dhcpDirectBinding{
			orgID: orgID, scopeID: scopeID, nodeID: assignment.NodeID, siteID: assignment.SiteID,
			interfaceName: assignment.InterfaceName, serverAddress: address, subnet: subnet,
		})
	}
	return bindings, nil
}

func sameDHCPAddressFamily(family string, address netip.Addr) bool {
	if !address.IsValid() || address.Is4In6() {
		return false
	}
	return family == "ipv4" && address.Is4() || family == "ipv6" && address.Is6()
}

func usableDHCPScopeAddress(subnet netip.Prefix, address netip.Addr) bool {
	if address == subnet.Masked().Addr() {
		return false
	}
	if !address.Is4() || subnet.Bits() > 30 {
		return true
	}
	network := subnet.Masked().Addr().As4()
	bytes := address.As4()
	maskBits := uint32(subnet.Bits())
	mask := ^uint32(0) << (32 - maskBits)
	base := uint32(network[0])<<24 | uint32(network[1])<<16 | uint32(network[2])<<8 | uint32(network[3])
	broadcast := base | ^mask
	value := uint32(bytes[0])<<24 | uint32(bytes[1])<<16 | uint32(bytes[2])<<8 | uint32(bytes[3])
	return value != broadcast
}

func dhcpAddressAssigned(addresses []net.Addr, expected netip.Addr) bool {
	for _, value := range addresses {
		prefix, err := netip.ParsePrefix(value.String())
		if err == nil && prefix.Addr().Unmap() == expected {
			return true
		}
		address, err := netip.ParseAddr(value.String())
		if err == nil && address.Unmap() == expected {
			return true
		}
	}
	return false
}

func directDHCPDestinationAllowed(family string, destination netip.Addr) bool {
	if !destination.IsValid() {
		return false
	}
	if family == "ipv4" {
		return destination.Unmap().Is4()
	}
	return family == "ipv6" && destination.Is6() && !destination.Is4In6()
}

func directDHCPv4DestinationMatches(destination netip.Addr, binding dhcpDirectBinding) bool {
	destination = destination.Unmap()
	if destination == binding.serverAddress {
		return true
	}
	if destination == netip.MustParseAddr("255.255.255.255") {
		return true
	}
	broadcast, ok := dhcpIPv4Broadcast(binding.subnet)
	return ok && destination == broadcast
}

func dhcpIPv4Broadcast(subnet netip.Prefix) (netip.Addr, bool) {
	if !subnet.Addr().Is4() || subnet.Bits() > 30 {
		return netip.Addr{}, false
	}
	network := subnet.Masked().Addr().As4()
	maskBits := uint32(subnet.Bits())
	mask := ^uint32(0) << (32 - maskBits)
	base := uint32(network[0])<<24 | uint32(network[1])<<16 | uint32(network[2])<<8 | uint32(network[3])
	broadcast := base | ^mask
	return netip.AddrFrom4([4]byte{byte(broadcast >> 24), byte(broadcast >> 16), byte(broadcast >> 8), byte(broadcast)}), true
}

func directDHCPv6DestinationMatches(destination netip.Addr, binding dhcpDirectBinding) bool {
	destination = destination.WithZone("")
	return destination == binding.serverAddress || destination == netip.MustParseAddr("ff02::1:2")
}

func systemDHCPInterfaceLookup(index int) (net.Interface, []net.Addr, error) {
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return net.Interface{}, nil, err
	}
	addresses, err := iface.Addrs()
	return *iface, addresses, err
}
