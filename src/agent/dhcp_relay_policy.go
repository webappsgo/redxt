package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

const maxAgentDHCPRelayAssignments = 256
const maxAgentDHCPRelayPolicyBytes = 64 << 10

var agentDHCPRelaySiteIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type agentDHCPRelayPolicy struct {
	Assignments *[]DHCPRelayAssignment `json:"assignments"`
}

func decodeAgentDHCPRelayPolicy(body json.RawMessage) ([]DHCPRelayAssignment, error) {
	if len(body) == 0 || len(body) > maxAgentDHCPRelayPolicyBytes {
		return nil, fmt.Errorf("invalid DHCP relay policy size")
	}
	var policy agentDHCPRelayPolicy
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) != io.EOF || policy.Assignments == nil || len(*policy.Assignments) > maxAgentDHCPRelayAssignments {
		return nil, fmt.Errorf("invalid DHCP relay assignment list")
	}
	seen := make(map[string]struct{}, len(*policy.Assignments))
	for index := range *policy.Assignments {
		assignment := &(*policy.Assignments)[index]
		prefix, err := netip.ParsePrefix(assignment.Subnet)
		if err != nil || prefix != prefix.Masked() || assignment.ScopeID < 1 ||
			!agentDHCPRelaySiteIDPattern.MatchString(assignment.SiteID) ||
			strings.TrimSpace(assignment.InterfaceName) != assignment.InterfaceName ||
			assignment.InterfaceName == "" || len(assignment.InterfaceName) > 255 {
			return nil, fmt.Errorf("invalid DHCP relay assignment")
		}
		for _, char := range assignment.InterfaceName {
			if char < 0x20 || char == 0x7f {
				return nil, fmt.Errorf("invalid DHCP relay interface")
			}
		}
		if (assignment.Family == "ipv4" && !prefix.Addr().Is4()) || (assignment.Family == "ipv6" && (!prefix.Addr().Is6() || prefix.Addr().Is4In6())) || (assignment.Family != "ipv4" && assignment.Family != "ipv6") {
			return nil, fmt.Errorf("DHCP relay family does not match subnet")
		}
		key := fmt.Sprintf("%d\x00%s\x00%s", assignment.ScopeID, assignment.SiteID, assignment.InterfaceName)
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("duplicate DHCP relay assignment")
		}
		seen[key] = struct{}{}
	}
	slices.SortFunc(*policy.Assignments, func(left, right DHCPRelayAssignment) int {
		return strings.Compare(fmt.Sprintf("%020d\x00%s\x00%s", left.ScopeID, left.SiteID, left.InterfaceName), fmt.Sprintf("%020d\x00%s\x00%s", right.ScopeID, right.SiteID, right.InterfaceName))
	})
	return *policy.Assignments, nil
}

func validateAgentDHCPRelayInterfaces(assignments []DHCPRelayAssignment) error {
	for _, assignment := range assignments {
		iface, err := net.InterfaceByName(assignment.InterfaceName)
		if err != nil {
			return fmt.Errorf("assigned DHCP relay interface %q is unavailable", assignment.InterfaceName)
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return fmt.Errorf("read assigned DHCP relay interface %q: %w", assignment.InterfaceName, err)
		}
		values := make([]string, 0, len(addresses))
		for _, address := range addresses {
			values = append(values, address.String())
		}
		if _, err := agentDHCPRelayLinkAddress(assignment, values); err != nil {
			return fmt.Errorf("assigned DHCP relay interface %q: %w", assignment.InterfaceName, err)
		}
	}
	return nil
}

func agentDHCPRelayLinkAddress(assignment DHCPRelayAssignment, addresses []string) (netip.Addr, error) {
	prefix, err := netip.ParsePrefix(assignment.Subnet)
	if err != nil || prefix != prefix.Masked() ||
		(assignment.Family == "ipv4" && !prefix.Addr().Is4()) ||
		(assignment.Family == "ipv6" && (!prefix.Addr().Is6() || prefix.Addr().Is4In6())) ||
		(assignment.Family != "ipv4" && assignment.Family != "ipv6") {
		return netip.Addr{}, fmt.Errorf("invalid DHCP relay family or subnet")
	}
	matching := make([]netip.Addr, 0, 1)
	for _, value := range addresses {
		addressPrefix, parseErr := netip.ParsePrefix(value)
		var address netip.Addr
		if parseErr == nil {
			address = addressPrefix.Addr()
		} else if address, parseErr = netip.ParseAddr(value); parseErr != nil {
			continue
		}
		address = address.Unmap()
		if !address.IsValid() || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() ||
			address.Is4() != prefix.Addr().Is4() || !prefix.Contains(address) {
			continue
		}
		matching = append(matching, address)
	}
	if len(matching) == 0 {
		return netip.Addr{}, fmt.Errorf("interface has no address in the assigned client subnet")
	}
	slices.SortFunc(matching, func(left, right netip.Addr) int { return left.Compare(right) })
	return matching[0], nil
}
